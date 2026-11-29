package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"charm.land/bubbles/v2/textarea"
	"charm.land/bubbles/v2/textinput"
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

// receivedMsg represents an incoming chat message from another participant
type receivedMsg struct {
	senderName string
	text       string
}

// statusMsg reports session or connection status text to the update loop
type statusMsg string

// sessionEndedMsg reports that an active session has finished, carrying any error returned by the session
type sessionEndedMsg struct {
	err error
}

// presenceMsg represents a participant presence event received from the active session.
type presenceMsg struct {
	kind string
	name string
}

// startedMsg reports the result of starting a chat session.
type startedMsg struct {
	activeSession *session.Session
	err           error
}

// flags (name and room are optional)
var name = flag.String("name", "", "name to display")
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

	// set up the function that starts the session
	startSession := func(room, name, password string) tea.Cmd {
		return func() tea.Msg {
			config := session.Config{
				DisplayName:  name,
				RoomName:     room,
				Password:     password,
				RelayHost:    *relayHost,
				SocksAddress: *socksAddress,
				OnMessage:    func(senderName, text string) { program.Send(receivedMsg{senderName, text}) },
				OnPresence:   func(kind, name string) { program.Send(presenceMsg{kind, name}) },
			}
			activeSession, err := config.Start()
			return startedMsg{activeSession, err}
		}
	}

	// set up the TUI
	program = tea.NewProgram(newModel(*room, *name, startSession))

	// remove prefixes from logs, and route them to the TUI's status writer so they get handled correctly
	log.SetFlags(0)
	log.SetOutput(statusWriter{program})

	// run the program
	finalModel, err := program.Run()

	log.SetOutput(os.Stderr) // log to stderr
	if err != nil {
		return fmt.Errorf("tui error: %w", err)
	}

	// close whatever session was active
	if final := finalModel.(*model); final.activeSession != nil {
		_ = final.activeSession.Close()
	}
	return nil
}

type model struct {
	messagePane  viewport.Model
	input        textarea.Model
	messageLines []string
	screen       int
	windowWidth  int

	fields      []textinput.Model
	activeField int
	promptErr   error
	lastStatus  string

	roomName    string
	displayName string

	othersPresent int           // number of other people in the room
	outgoing      chan<- []byte // channel for outgoing messages, send-only, from session.Session

	activeSession *session.Session
	startSession  func(room, name, password string) tea.Cmd
}

const (
	screenPrompt = iota
	screenConnecting
	screenChat
)

const (
	fieldName = iota
	fieldRoom
	fieldPassword
)

func newModel(roomName, displayName string, startSession func(room, name, password string) tea.Cmd) *model {
	// main chat input
	input := textarea.New()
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

	// message pane
	messagePane := viewport.New()
	messagePane.SoftWrap = true

	// fields for the prompt screen
	inputRoom := textinput.New()
	inputName := textinput.New()
	inputPassword := textinput.New()

	inputRoom.Prompt = "room      "
	inputName.Prompt = "name      "
	inputPassword.Prompt = "password  "

	inputRoom.Placeholder = "my room"
	inputName.Placeholder = "anonymous"
	inputPassword.Placeholder = "room password"

	inputRoom.CharLimit = chat.RoomNameMaxSize
	inputName.CharLimit = chat.DisplayNameMaxLen

	inputPassword.EchoMode = textinput.EchoPassword
	inputPassword.EchoCharacter = '•'

	inputRoom.SetVirtualCursor(false)
	inputName.SetVirtualCursor(false)
	inputPassword.SetVirtualCursor(false)

	// if any flags were passed, set the values of the fields. focus on the first empty field
	if roomName != "" {
		inputRoom.SetValue(roomName)
	}
	if displayName != "" {
		inputName.SetValue(displayName)
	}

	fields := []textinput.Model{
		fieldName:     inputName,
		fieldRoom:     inputRoom,
		fieldPassword: inputPassword,
	}

	// focus on the first empty field
	activeField := fieldPassword
	if roomName == "" {
		activeField = fieldRoom
	}
	if displayName == "" {
		activeField = fieldName
	}
	fields[activeField].Focus()

	return &model{
		messagePane:  messagePane,
		input:        input,
		messageLines: []string{},
		roomName:     roomName,
		displayName:  displayName,
		startSession: startSession,
		fields:       fields,
		activeField:  activeField,
	}
}

func (m *model) Init() tea.Cmd {
	return nil
}

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	// quit should work on all screens
	if key, ok := msg.(tea.KeyPressMsg); ok && key.String() == "ctrl+c" {
		return m, tea.Quit
	}

	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		// at window resizing, update sizes of all components to match
		m.windowWidth = msg.Width
		m.input.SetWidth(msg.Width)
		m.messagePane.SetWidth(msg.Width)
		m.messagePane.SetHeight(msg.Height - m.input.Height() - statusLineHeight - statusMarginBottom)
		return m, nil
	case statusMsg:
		m.addMessageLine(systemStyle.Render("[SYSTEM] " + string(msg)))
		m.lastStatus = string(msg) // for the connecting screen
		return m, nil
	case sessionEndedMsg:
		// when the session ends, close the active session and go back to the prompt screen,
		// setting any error that occurred
		_ = m.activeSession.Close()
		m.activeSession = nil
		m.othersPresent = 0
		m.screen = screenPrompt
		m.promptErr = msg.err
		m.fields[fieldPassword].Focus()
		m.activeField = fieldPassword

		return m, nil
	case startedMsg:
		// on error, return to the prompt screen
		if msg.err != nil {
			m.screen = screenPrompt
			m.promptErr = msg.err
			return m, nil
		}

		// otherwise, switch to the chat screen and start the session
		activeSession := msg.activeSession
		m.activeSession = activeSession
		m.outgoing = activeSession.Outgoing
		m.displayName, m.roomName = m.fields[fieldName].Value(), m.fields[fieldRoom].Value()
		m.input.Placeholder = "message " + m.roomName + "..."
		m.fields[fieldPassword].Reset() // only reset the password field, not the room or name fields
		m.screen = screenChat
		return m, func() tea.Msg {
			return sessionEndedMsg{activeSession.Run()}
		}
	}

	switch m.screen {
	case screenPrompt:
		return m, m.updatePrompt(msg)
	case screenChat:
		return m, m.updateChat(msg)
	}
	return m, nil
}

func (m *model) updatePrompt(msg tea.Msg) tea.Cmd {
	// handle all special keybinds
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		switch msg.String() {
		case "enter":
			if m.activeField == fieldPassword {
				m.screen = screenConnecting
				m.promptErr, m.lastStatus = nil, ""
				return m.startSession(m.fields[fieldRoom].Value(), m.fields[fieldName].Value(), m.fields[fieldPassword].Value())
			}
			return m.moveFocus(1)
		case "tab", "down":
			return m.moveFocus(1)
		case "shift+tab", "up":
			return m.moveFocus(-1)
		}
	}

	// send everything else to the focused field
	var fieldCmd tea.Cmd
	m.fields[m.activeField], fieldCmd = m.fields[m.activeField].Update(msg)
	return fieldCmd
}

// moveFocus blurs the current field, moves focus by increment with wrapping, and returns the focus command.
func (m *model) moveFocus(increment int) tea.Cmd {
	m.fields[m.activeField].Blur()
	m.activeField += increment
	if m.activeField >= len(m.fields) {
		m.activeField = 0
	} else if m.activeField < 0 {
		m.activeField = len(m.fields) - 1
	}
	return m.fields[m.activeField].Focus()
}

func (m *model) updateChat(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		// handle special keybindings
		switch msg.String() {
		case "pgup":
			m.messagePane.PageUp()
			return nil
		case "pgdown":
			m.messagePane.PageDown()
			return nil
		case "enter":
			// convert newlines to spaces. newlines might get handled correctly in the future
			text := strings.ReplaceAll(m.input.Value(), "\n", " ")
			if len(text) == 0 {
				return nil
			}
			// input checks rune length, but we need to check the byte length before sending
			if len(text) > chat.MessageMaxLen {
				m.addMessageLine(systemStyle.Render(
					fmt.Sprintf("[SYSTEM] message too long: %d bytes, at most %d", len(text), chat.MessageMaxLen)))
				return nil
			}

			select {
			case m.outgoing <- []byte(text):
				m.addMessageLine(ownNameStyle.Render(m.displayName) + ": " + text)
				m.input.Reset()
			default:
				m.addMessageLine(systemStyle.Render("[SYSTEM] queue full, try again"))
			}
			return nil
		}
	case tea.MouseWheelMsg:
		// scroll the message pane up or down
		var paneCmd tea.Cmd
		m.messagePane, paneCmd = m.messagePane.Update(msg)
		return paneCmd
	case receivedMsg:
		m.addMessageLine(nameStyle.Render(msg.senderName) + ": " + msg.text)
		return nil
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
		return nil
	}

	// send everything else to the input field
	var inputCmd tea.Cmd
	m.input, inputCmd = m.input.Update(msg)
	return inputCmd
}

func (m *model) View() tea.View {
	var view tea.View
	if m.screen == screenChat {
		view = m.chatView()
	} else {
		view = m.promptView() // prompt and connection screen
	}
	view.AltScreen = true
	return view
}

func (m *model) chatView() tea.View {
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
	view.MouseMode = tea.MouseModeCellMotion
	return view
}

var promptHelp = helpKeybindStyle.Render("tab/down ") + helpActionStyle.Render("next • ") +
	helpKeybindStyle.Render("shift+tab/up ") + helpActionStyle.Render("previous • ") +
	helpKeybindStyle.Render("enter ") + helpActionStyle.Render("connect")

var connectionHelp = helpKeybindStyle.Render("ctrl+c ") + helpActionStyle.Render("quit")

func (m *model) promptView() tea.View {
	lines := []string{titleStyle.Render("unobservable chat"), ""}
	for _, field := range m.fields {
		lines = append(lines, field.View())
	}
	lines = append(lines, "")

	switch {
	case m.screen == screenConnecting:
		lines = append(lines, systemStyle.Render("connecting... "+m.lastStatus), "", connectionHelp)
	case m.promptErr != nil:
		lines = append(lines, errorStyle.Render(m.promptErr.Error()), "", helpStyle.Render(promptHelp))
	default:
		lines = append(lines, "", "", helpStyle.Render(promptHelp))
	}

	view := tea.NewView(strings.Join(lines, "\n"))
	if m.screen == screenPrompt {
		cursor := m.fields[m.activeField].Cursor()
		if cursor != nil {
			cursor.Y += 2 + m.activeField // title and blank line above the fields
		}
		view.Cursor = cursor
	}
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
