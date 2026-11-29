package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"charm.land/bubbles/v2/textarea"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/xLTJ/unobservable_chat/chat"
	"github.com/xLTJ/unobservable_chat/session"
)

const (
	maxMessageLines    = 1000
	inputHeight        = 3
	statusLineHeight   = 1
	statusMarginBottom = 1
)

type receivedMsg struct {
	senderName string
	text       string
}
type statusMsg string
type sessionEndedMsg struct {
	err error
}
type presenceMsg struct {
	kind string
	name string
}

// flags (until a prompt is implemented in the TUI)
var name = flag.String("name", "Anonymous", "name to display")
var room = flag.String("room", "", "name of room to join")
var relayHost = flag.String("relay", "127.0.0.1", "host of relay")
var socksAddress = flag.String("socks", "", "address of socks proxy, empty for direct") // check params for which to use

func main() {
	flag.Parse()

	err := run()
	if err != nil {
		log.Fatal(err)
	}
}

func run() error {
	var program *tea.Program

	// password comes from environment variable until a prompt is implemented in the TUI
	password := os.Getenv("UC_PASSWORD")
	if password == "" {
		return fmt.Errorf("environment variable UC_PASSWORD is not set")
	}

	config := session.Config{
		DisplayName:  *name,
		RoomName:     *room,
		Password:     password,
		RelayHost:    *relayHost,
		SocksAddress: *socksAddress,
		OnMessage:    func(senderName, text string) { program.Send(receivedMsg{senderName, text}) },
		OnPresence:   func(kind, name string) { program.Send(presenceMsg{kind, name}) },
	}

	// set up the session
	activeSession, err := config.Start()
	if err != nil {
		return fmt.Errorf("failed to start session: %v", err)
	}
	defer func() { _ = activeSession.Close() }()

	// set up the TUI
	program = tea.NewProgram(newModel(activeSession.Outgoing, *room, *name))

	// remove prefixes from logs, and route them to the TUI's status writer so they get handled correctly
	log.SetFlags(0)
	log.SetOutput(statusWriter{program})

	// launch the session and the TUI. the session runs in a goroutine,
	// and once it ends, it sends a session end message to the TUI, making it quit
	go func() { program.Send(sessionEndedMsg{activeSession.Run()}) }()
	finalModel, err := program.Run()

	log.SetOutput(os.Stderr) // log to stderr
	if err != nil {
		return fmt.Errorf("session ended with error: %v", err)
	}

	return finalModel.(*model).sessionErr
}

type model struct {
	messagePane   viewport.Model
	input         textarea.Model
	messageLines  []string
	outgoing      chan<- []byte // channel for outgoing messages, send-only, from session.Session
	roomName      string
	displayName   string
	windowWidth   int
	sessionErr    error // set when session ends
	othersPresent int   // number of other people in the room
}

func newModel(outgoing chan<- []byte, roomName, displayName string) *model {
	input := textarea.New()
	input.Placeholder = "message " + roomName + "..."
	input.ShowLineNumbers = false
	input.CharLimit = chat.MessageMaxLen
	input.SetHeight(inputHeight)
	input.KeyMap.InsertNewline.SetEnabled(false)
	input.SetVirtualCursor(false)
	input.Focus()
	input.SetPromptFunc(2, func(info textarea.PromptInfo) string {
		if info.LineNumber == 0 {
			return "> "
		}
		return ""
	})

	inputStyles := input.Styles()
	inputStyles.Focused.CursorLine = inputFocusedCursorLineStyle
	input.SetStyles(inputStyles)

	messagePane := viewport.New()
	messagePane.SoftWrap = true

	return &model{
		messagePane:  messagePane,
		input:        input,
		messageLines: []string{},
		outgoing:     outgoing,
		roomName:     roomName,
		displayName:  displayName,
		sessionErr:   nil,
	}
}

func (m *model) Init() tea.Cmd {
	return nil
}

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		// at window resizing, update sizes of all components to match
		m.windowWidth = msg.Width
		m.input.SetWidth(msg.Width)
		m.messagePane.SetWidth(msg.Width)
		m.messagePane.SetHeight(msg.Height - m.input.Height() - statusLineHeight - statusMarginBottom)
		return m, nil
	case tea.KeyPressMsg:
		// handle special keybindings
		switch msg.String() {
		case "ctrl+c":
			return m, tea.Quit
		case "pgup":
			m.messagePane.PageUp()
			return m, nil
		case "pgdown":
			m.messagePane.PageDown()
			return m, nil
		case "enter":
			// convert newlines to spaces. newlines might get handled correctly in the future
			text := strings.ReplaceAll(m.input.Value(), "\n", " ")
			if len(text) == 0 {
				return m, nil
			}
			// input checks rune length, but we need to check the byte length before sending
			if len(text) > chat.MessageMaxLen {
				m.addMessageLine(systemStyle.Render(
					fmt.Sprintf("[SYSTEM] message too long: %d bytes, at most %d", len(text), chat.MessageMaxLen)))
				return m, nil
			}

			select {
			case m.outgoing <- []byte(text):
				m.addMessageLine(ownNameStyle.Render(m.displayName) + ": " + text)
				m.input.Reset()
			default:
				m.addMessageLine(systemStyle.Render("[SYSTEM] queue full, try again"))
			}
			return m, nil
		}
	case receivedMsg:
		m.addMessageLine(nameStyle.Render(msg.senderName) + ": " + msg.text)
		return m, nil
	case statusMsg:
		m.addMessageLine(systemStyle.Render("[SYSTEM] " + string(msg)))
		return m, nil
	case sessionEndedMsg:
		m.sessionErr = msg.err
		return m, tea.Quit
	case presenceMsg:
		switch msg.kind {
		case "joined":
			m.addMessageLine(systemStyle.Render("[SYSTEM] " + msg.name + " joined"))
			m.othersPresent++
		case "here":
			m.addMessageLine(systemStyle.Render("[SYSTEM] " + msg.name + " is here"))
			m.othersPresent++
		case "left":
			m.addMessageLine(systemStyle.Render("[SYSTEM] " + msg.name + " left"))
			m.othersPresent--
		}
		return m, nil
	}

	// send everything else to the input field
	var inputCmd tea.Cmd
	m.input, inputCmd = m.input.Update(msg)
	return m, inputCmd
}

func (m *model) View() tea.View {
	statusLine := statusStyle.Width(m.windowWidth).Render(
		fmt.Sprintf("%s [connected users: %d] // joined as %s", m.roomName, m.othersPresent+1, statusNameStyle.Render(m.displayName)),
	)
	paneView := m.messagePane.View()
	view := tea.NewView(statusLine + "\n" + paneView + "\n" + m.input.View())
	inputCursor := m.input.Cursor()
	if inputCursor != nil {
		inputCursor.Y += statusLineHeight + statusMarginBottom + lipgloss.Height(
			paneView) // set cursor below message pane and status line
	}
	view.Cursor = inputCursor
	view.AltScreen = true
	return view
}

func (m *model) addMessageLine(line string) {
	// check if the viewport is at the bottom of the content before adding the line
	atBottom := m.messagePane.AtBottom()
	m.messageLines = append(m.messageLines, line)

	// if the number of lines exceeds the limit, remove the oldest line
	if len(m.messageLines) > maxMessageLines {
		m.messageLines = m.messageLines[1:]
	}

	// then update the viewport, and if the viewport was at the bottom, scroll to the bottom
	m.messagePane.SetContentLines(m.messageLines)
	if atBottom {
		m.messagePane.GotoBottom()
	}
}

type statusWriter struct {
	program *tea.Program
}

func (w statusWriter) Write(line []byte) (n int, err error) {
	w.program.Send(statusMsg(strings.TrimRight(string(line), "\n")))
	return len(line), nil
}
