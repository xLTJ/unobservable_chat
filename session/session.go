package session

import (
	"crypto/cipher"
	"fmt"
	"log"
	"net"
	"time"
	"unicode/utf8"

	"filippo.io/cpace"
	"github.com/xLTJ/unobservable_chat/chat"
	"golang.org/x/net/proxy"
)

const payloadChanSize = 100

// Config holds the configuration for a session. RoomName and Password are not normalised here; it is done in Start().
type Config struct {
	DisplayName  string
	RoomName     string
	Password     string
	RelayHost    string
	SocksAddress string
	TimingLog    *log.Logger
	OnMessage    func(senderName, text string)
	OnPresence   func(kind, name string)
}

type Session struct {
	conn       net.Conn
	name       string
	Outgoing   chan []byte                   // channel for outgoing messages
	onMessage  func(senderName, text string) // callback for incoming messages
	onPresence func(kind, name string)       // callback for presence updates

	aead     cipher.AEAD
	kRoom    []byte
	roomName string
	password string

	sid              []byte
	cpaceState       *cpace.State
	cpaceContext     *cpace.ContextInfo
	handshakeOutChan chan chat.Frame  // channel for outgoing handshake messages
	keyReadyChan     chan cipher.AEAD // channel to pass the key to the send goroutine, avoiding a race condition

	messagesInProgress map[[4]byte]*inProgress // messages in progress, keyed by sender id
	cellsSinceKey      int
	members            map[[4]byte]*member // map of members, indexed by sender id

	timingLog *log.Logger // timing logger
}

// inProgress is used to keep track of fragmented messages that are being received
type inProgress struct {
	msgNum            uint16
	nextFragmentIndex byte
	body              []byte
}

func (c Config) Start() (*Session, error) {
	password, err := chat.NormalisePassword(c.Password)
	if err != nil {
		return nil, fmt.Errorf("failed to normalise password: %v", err)
	}

	roomName, err := chat.NormaliseRoomName(c.RoomName)
	if err != nil {
		return nil, fmt.Errorf("failed to normalise room name: %v", err)
	}

	if len(c.DisplayName) > chat.DisplayNameMaxLen || len(c.DisplayName) == 0 {
		return nil, fmt.Errorf("invalid display name size: %q", c.DisplayName)
	}
	if !utf8.ValidString(c.DisplayName) {
		return nil, fmt.Errorf("invalid display name: %q", c.DisplayName)
	}

	var connection net.Conn

	// if socks is empty, connect directly to relay, otherwise connect through socks
	if c.SocksAddress == "" {
		log.Println("connecting to relay...")
		connection, err = net.Dial("tcp", net.JoinHostPort(c.RelayHost, chat.DefaultPort))
	} else {
		dialer, socksErr := proxy.SOCKS5("tcp", c.SocksAddress,
			&proxy.Auth{User: c.DisplayName, Password: "x"}, // auth so clients go through different TOR circuits
			proxy.Direct,
		)
		if socksErr != nil {
			return nil, fmt.Errorf("failed to create SOCKS dial: %v", socksErr)
		}
		log.Println("sat up SOCKS")
		log.Printf("connecting to relay at %s...", c.RelayHost)
		connection, err = dialer.Dial("tcp", net.JoinHostPort(c.RelayHost, chat.DefaultPort))
	}

	if err != nil {
		return nil, fmt.Errorf("failed to connect to relay: %v", err)
	}
	log.Println("connected to relay")

	session := &Session{
		conn:               connection,
		name:               c.DisplayName,
		Outgoing:           make(chan []byte, payloadChanSize),
		roomName:           roomName,
		password:           password,
		cpaceContext:       chat.MakeCpaceContext(roomName),
		handshakeOutChan:   make(chan chat.Frame, chat.RoomCap-1),
		keyReadyChan:       make(chan cipher.AEAD, 1),
		messagesInProgress: make(map[[4]byte]*inProgress),
		cellsSinceKey:      0,
		members:            make(map[[4]byte]*member),
		timingLog:          c.TimingLog,
		onMessage:          c.OnMessage,
		onPresence:         c.OnPresence,
	}

	err = session.handleOnboarding()
	if err != nil {
		_ = session.Close()
		return nil, fmt.Errorf("onboarding failed: %v", err)
	}
	return session, nil
}

func (s *Session) Run() error {
	errorChan := make(chan error, 2)
	go func() { errorChan <- s.receive() }()
	go func() { errorChan <- s.send() }()
	return <-errorChan
}

func (s *Session) Close() error { return s.conn.Close() }

// logCell writes a timing-log line. does nothing when -timing flag is off.
func (s *Session) logCell(timeStamp time.Time, direction, event string) {
	if s.timingLog == nil {
		return
	}
	s.timingLog.Printf("%d %s %s", timeStamp.UnixMicro(), direction, event)
}

// dataEvent names a data cell for the timing log, from its plaintext.
func dataEvent(plaintext chat.Plaintext) string {
	switch {
	case plaintext.Flag == chat.FlagDummy:
		return "dummy"
	case plaintext.Last:
		return "msg"
	default:
		return "frag"
	}
}
