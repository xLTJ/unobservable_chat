package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/xLTJ/unobservable_chat/session"
)

// flags
var name = flag.String("name", "Anonymous", "name to display")
var room = flag.String("room", "", "name of room to join")
var relayHost = flag.String("relay", "127.0.0.1", "host of relay")
var socksAddress = flag.String("socks", "", "address of socks proxy, empty for direct") // check params for which to use
var timingLogPath = flag.String("timing", "", "path to timing log. logs are off when empty")

func main() {
	// do whatever here idk
	flag.Parse()

	// run client, log any exit errors
	err := run()
	if err != nil {
		log.Fatal(err)
	}
}

func run() error {
	// before anything else, get the password from the environment. no password = instant death
	password := os.Getenv("UC_PASSWORD")
	if password == "" {
		return fmt.Errorf("environment variable UC_PASSWORD is not set")
	}

	// set up timing log
	var timingLog *log.Logger
	if *timingLogPath != "" {
		// open timing log. write-only, create if it doesn't exist, truncate (overwrite) if it does
		timingLogFile, err := os.OpenFile(*timingLogPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return fmt.Errorf("failed to open timing log: %v", err)
		}
		defer func() { _ = timingLogFile.Close() }()
		timingLog = log.New(timingLogFile, "", 0)
	}

	// now for setting up the session
	config := session.Config{
		DisplayName:  *name,
		RoomName:     *room,
		Password:     password,
		RelayHost:    *relayHost,
		SocksAddress: *socksAddress,
		TimingLog:    timingLog,
		OnMessage:    func(senderName, text string) { fmt.Printf("%s: %s\n", senderName, text) },
		OnPresence:   func(kind, name string) { log.Printf("%s %s", name, kind) },
	}

	activeSession, err := config.Start()
	if err != nil {
		return fmt.Errorf("failed to start session: %v", err)
	}
	defer func() { _ = activeSession.Close() }()

	// launch all the goroutines
	errorChan := make(chan error, 2)
	go func() { errorChan <- activeSession.Run() }()
	go func() { errorChan <- handleInput(activeSession.Outgoing) }()
	return <-errorChan
}
