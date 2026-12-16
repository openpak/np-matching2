// Command np-matching2 is the PS3 Matching2 agent: plain TCP (3480) and TLS (8443, the no-SNI front) listeners
// speaking the firmware's wire, over the neutral matchmaking core.
package main

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"openpak/np-common/coreclient"
	"openpak/np-common/nphttp"
	"openpak/np-common/ticket"
	"openpak/np-common/tlsfront"
	"openpak/np-matching2/agent"
	"openpak/np-matching2/front"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "ticket" {
		if err := issueTicket(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ticket:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "testclient" {
		if err := testclient(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "testclient:", err)
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		slog.Error("np-matching2 stopped", "err", err)
		os.Exit(1)
	}
}

func run() error {
	lvl := slog.LevelInfo
	if os.Getenv("NP_LOG_LEVEL") == "debug" {
		lvl = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	titles, err := loadTitles()
	if err != nil {
		return err
	}
	store, err := agent.OpenStore(ctx, os.Getenv("NP_DATABASE_URL"))
	if err != nil {
		return err
	}
	defer store.Close()
	signer, err := ticket.Load(os.Getenv("NP_TICKET_KEY"))
	if err != nil {
		return err
	}
	acct, err := coreclient.Dial(nphttp.Env("NP_CORE_ADDR", "localhost:7000"), os.Getenv("NP_CORE_KEY"))
	if err != nil {
		return err
	}
	defer acct.Close()
	mm, conn, err := agent.DialMatchmaking(os.Getenv("NP_MATCHMAKING_ADDR"), os.Getenv("NP_MATCHMAKING_KEY"))
	if err != nil {
		return err
	}
	defer conn.Close()
	a := &agent.Agent{Rooms: mm, Titles: titles, Store: store, Tickets: signer, Account: acct, Core: mm, Log: log, RoomHost: nphttp.Env("NP_MATCHING_HOST", "matching.np.community.playstation.net"), RoomPort: 3480, RoomEvents: os.Getenv("NP_MATCHING_ROOM_EVENTS") == "1", NoSigOpt: os.Getenv("NP_MATCHING_SIGOPT_OFF") == "1"}
	if a.NoSigOpt {
		log.Warn("np-matching2 signalling option off (NP_MATCHING_SIGOPT_OFF=1): rooms answer an empty 0x6d, no PS3 starts signalling")
	}
	// Cross-play is always on: PS3 search lists the Wii U rooms of the group. NP_MATCHING_CROSSPLAY_OFF=1 is an incident kill switch.
	if os.Getenv("NP_MATCHING_CROSSPLAY_OFF") == "1" {
		log.Warn("np-matching2 cross-play listing OFF (kill switch NP_MATCHING_CROSSPLAY_OFF)")
	} else {
		a.CrossNetworks = []string{"wiiu"}
		log.Info("np-matching2 cross-play listing on", "networks", a.CrossNetworks)
	}

	if dir := os.Getenv("NP_CAPTURE_DIR"); dir != "" {
		os.MkdirAll(dir, 0o700)
		a.Capture = &agent.Capture{Dir: dir}
	}
	go a.Stats.Run(log, ctx.Done())
	go func() {
		for range time.Tick(time.Hour) {
			store.Purge(ctx)
		}
	}()

	go a.RunHeartbeats(ctx)

	plain, err := net.Listen("tcp", nphttp.Env("NP_PLAIN_ADDR", ":3480"))
	if err != nil {
		return err
	}
	go serve(plain, a.ServePlain)

	// TLS side: the firmware's no-SNI hello is told from D2R's by front.Classify; D2R keeps the old path.
	ca, err := tlsfront.Load(os.Getenv("NP_TLS_CA_CERT"), os.Getenv("NP_TLS_CA_KEY"))
	if err != nil {
		return err
	}
	ca.Fallback = nphttp.Env("NP_MATCHING_HOST", "matching.np.community.playstation.net")
	tlsCfg := ca.Config()
	legacy := func(c net.Conn) { a.ServeTLS(tls.Server(c, tlsCfg)) }
	other := func(c net.Conn) { c.Close() }
	if f := os.Getenv("NP_NOSNI_CERT"); f != "" {
		o, err := front.Terminate(f, os.Getenv("NP_NOSNI_KEY"), os.Getenv("NP_NOSNI_TARGET"))
		if err != nil {
			return err
		}
		other = o
	}
	ctr, err := front.CTR(os.Getenv("NP_CTR_CERT"), os.Getenv("NP_CTR_KEY"), os.Getenv("NP_CTR_TARGET"), os.Getenv("NP_CTR_SHOP_TARGET"))
	if err != nil {
		return fmt.Errorf("3DS TLS configuration: %w", err)
	}
	tl, err := net.Listen("tcp", nphttp.Env("NP_TLS_ADDR", ":8443"))
	if err != nil {
		return err
	}
	go front.Serve(tl, front.Handlers{CTR: ctr, Legacy: legacy, Other: other, Log: log, AgentHost: ca.Fallback})

	mux := http.NewServeMux()
	a.Register(mux)
	if os.Getenv("NP_BRIDGE_KEY") != "" {
		a.Bridge = mm
		a.RegisterBridge(mux)
		log.Info("np-matching2 bridge routes on (NP_BRIDGE_KEY)")
	}
	nphttp.Health(mux)
	log.Info("np-matching2 up", "titles", len(titles))
	return nphttp.Run(ctx, mux, nphttp.Env("NP_HTTP_ADDR", ":8538"), "", nil)
}

func serve(ln net.Listener, h func(net.Conn)) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go h(c)
	}
}

func loadTitles() (map[string]agent.Title, error) {
	// NP_MATCHING_TITLES: {"NPWR04270_00": {"title": "terraria", "passphrase": "<256 hex>"}, "NPWR05636_00": {"title": "minecraft", "passphrase": "<256 hex>"}}
	// Optional per title: "compat" (the room compatibility group) and "status" (the 0x1001 server status byte). The defaults are Terraria's
	// (old-gen-1.2.4, status 0); the title key "minecraft" defaults to its PS3 01.84 net version group and status 1.
	raw, err := os.ReadFile(os.Getenv("NP_MATCHING_TITLES"))
	if err != nil {
		return nil, fmt.Errorf("NP_MATCHING_TITLES: %w", err)
	}
	var cfg map[string]struct {
		Title, Passphrase, Compat string
		Status                    *byte
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("NP_MATCHING_TITLES: %w", err)
	}
	titles := map[string]agent.Title{}
	for id, t := range cfg {
		p, err := hex.DecodeString(t.Passphrase)
		if err != nil || len(p) != 128 || t.Title == "" {
			return nil, fmt.Errorf("NP_MATCHING_TITLES %s: want title and a 256-hex passphrase", id)
		}
		title := agent.Title{Key: t.Title, Pass: p, Compat: t.Compat}
		if t.Title == "minecraft" {
			if title.Compat == "" {
				title.Compat = "lce-ps3-0884"
			}
			title.Status = 1
		}
		if t.Status != nil {
			title.Status = *t.Status
		}
		titles[id] = title
	}
	return titles, nil
}
