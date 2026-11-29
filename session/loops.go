package session

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"filippo.io/cpace"
	"github.com/xLTJ/unobservable_chat/chat"
	"golang.org/x/crypto/chacha20poly1305"
)

type member struct {
	name            string
	lastSeenAtCell  int
	firstSeenAtCell int
	reported        bool
}

func (s *Session) receive() error {
	for {
		// start by sweeping the presence list to see if any members can be considered left
		for _, name := range sweepPresence(s.members, s.cellsSinceKey) {
			s.onPresence("left", name)
		}

		cell, err := chat.ReadCell(s.conn)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return fmt.Errorf("no reply from the room")
		}
		if err != nil {
			return fmt.Errorf("failed to read from server: %v", err)
		}
		logReadAt := time.Now()

		if s.aead != nil {
			s.cellsSinceKey++
		}

		// decode frame
		frame, err := chat.Decode(cell)
		if err != nil {
			// just drop invalid frames and continue
			s.logCell(logReadAt, "down", "invalid")
			continue
		}

		switch frame.Kind {
		case chat.KindData:
			s.logCell(logReadAt, "down", s.handleData(frame))

		case chat.KindHandshake:
			s.logCell(logReadAt, "down", "handshake")
			if err := s.handleHandshake(frame); err != nil {
				return fmt.Errorf("failed to handle handshake: %v", err)
			}
		case chat.KindRelayControl:
			// the client should never recieve a relay control frame from the relay after the first one, this is a bug
			s.logCell(logReadAt, "down", "control")
			log.Println("unexpected relay control frame, this should never happen")
			continue
		default:
			s.logCell(logReadAt, "down", "invalid")
			log.Println("unexpected frame kind: ", frame.Kind)
			continue
		}
	}
}

// notePresence records a sender as seen and returns "here" or "joined" once the sender's name is known.
func notePresence(members map[[4]byte]*member, senderId [4]byte, name string, cellCount int) string {
	mem, ok := members[senderId]

	if !ok {
		members[senderId] = &member{
			name:            name,
			lastSeenAtCell:  cellCount,
			firstSeenAtCell: cellCount,
			reported:        false,
		}
		mem = members[senderId]
	}
	mem.lastSeenAtCell = cellCount
	if mem.reported {
		return ""
	}

	if name == "" {
		return ""
	}
	mem.name = name

	mem.reported = true
	if mem.firstSeenAtCell > chat.HereWithinCells {
		return "joined"
	}
	return "here"
}

// sweepPresence removes members idle for the leave threshold and returns their names.
func sweepPresence(members map[[4]byte]*member, cellCount int) (removed []string) {
	for senderId, mem := range members {
		if cellCount >= mem.lastSeenAtCell+chat.LeaveAfterCells {
			delete(members, senderId)
			if mem.reported {
				removed = append(removed, mem.name)
			}
		}
	}

	return
}

// handleData handles data frames. it returns the event that was triggered by the frame if needed for the timinglog
func (s *Session) handleData(frame chat.Frame) string {
	// no aead means that the client has not yet joined a room, ignore data frames
	if s.aead == nil {
		return "nokey"
	}

	// open data to access plaintext
	plaintext, err := chat.OpenData(s.aead, frame)
	if errors.Is(err, chat.ErrOpen) {
		return "noopen" // ErrOpen drops silently if the frame is tampered with
	}
	if err != nil {
		log.Println("failed to open frame: ", err)
		return "invalid"
	}

	senderName, text, messageCompleted := "", "", false

	if plaintext.Flag == chat.FlagDummy {
		// for dummy messages, the payload is the sender's name
		senderName = string(plaintext.Payload)
	} else if body := reassembleMessage(s.messagesInProgress, plaintext); body != nil {
		// if reassembling the message returns a finished message, parse it
		senderName, text, err = chat.ParseBody(body)
		messageCompleted = true
		if err != nil {
			log.Println("failed to parse body: ", err)
			return dataEvent(plaintext)
		}
	}

	// note presence of the sender
	presenceKind := notePresence(s.members, plaintext.Sender, senderName, s.cellsSinceKey)
	if presenceKind != "" {
		s.onPresence(presenceKind, senderName)
	}
	// and if the message is complete, call the onMessage callback
	if messageCompleted {
		s.onMessage(senderName, text)
	}

	return dataEvent(plaintext)
}

// reassembleMessage reassembles the fragments of a message into a single message.
// it returns the reassembled message, or nil if the message is incomplete.
func reassembleMessage(messagesInProgress map[[4]byte]*inProgress, p chat.Plaintext) []byte {
	currentMessage, ok := messagesInProgress[p.Sender]

	if p.FragmentIndex == 0 {
		// no message in progress
		if ok {
			// if the fragment index is 0, there should be no message in progress. overwrite it and continue
			log.Println("received a fragment with index 0, but there is a message in progress. Dropping message in progress.")
		}
		messagesInProgress[p.Sender] = &inProgress{
			msgNum:            p.MsgNum,
			nextFragmentIndex: 0, // gets incremented later
			body:              make([]byte, 0, chat.MessageMaxLen),
		}
		currentMessage = messagesInProgress[p.Sender]
	} else {
		// there is a message in progress
		if !ok {
			// if the fragment index is not 0, there should be a message in progress. drop the message
			log.Println("received a fragment with index != 0, but there is no message in progress. Dropping...")
			return nil
		}
		// does the fragment index match the expected one?
		if currentMessage.nextFragmentIndex != p.FragmentIndex {
			log.Println("received a fragment with an unexpected index. Dropping...")
			delete(messagesInProgress, p.Sender)
			return nil
		}
		// does the message number match the expected one?
		if currentMessage.msgNum != p.MsgNum {
			log.Println("received a fragment with an unexpected message number. Dropping...")
			delete(messagesInProgress, p.Sender)
			return nil
		}
	}

	// add the payload to the message body, check if the message is too long
	currentMessage.body = append(currentMessage.body, p.Payload...)
	if len(currentMessage.body) > 1+chat.DisplayNameMaxLen+chat.MessageMaxLen {
		log.Println("received a message that is too long. Dropping...")
		delete(messagesInProgress, p.Sender)
		return nil
	}

	if !p.Last {
		// if this is not the last fragment, increment the fragment index and return
		currentMessage.nextFragmentIndex++

		// check if the next fragment would exceed the max
		if currentMessage.nextFragmentIndex >= chat.FragmentsMax {
			log.Println("received a message that would have too many fragments. Dropping...")
			delete(messagesInProgress, p.Sender)
		}

		return nil
	}

	// return the finished message and remove the message from the map
	delete(messagesInProgress, p.Sender)
	return currentMessage.body
}

func (s *Session) handleHandshake(frame chat.Frame) error {
	handshake, err := chat.ParseHandshake(frame)
	if err != nil {
		log.Println("failed to parse handshake: ", err)
		return nil
	}

	if s.kRoom != nil {
		// client is a member, check if subtype is correct, then exchange, wrap, reply
		s.answerJoin(handshake)
	} else {
		// otherwise client is a joiner, check subtype, see if sid matches, then finish and unwrap
		err := s.finishJoin(handshake)
		if err != nil {
			return fmt.Errorf("failed to finish join: %v", err)
		}
	}
	return nil
}

func (s *Session) answerJoin(handshake chat.Handshake) {
	if handshake.Subtype != chat.SubtypeMsgA {
		// normal traffic, ignore
		return
	}

	log.Println("user requested to join, exchanging...")
	msgB, memberISK, err := cpace.Exchange(s.password, s.cpaceContext, handshake.MsgA)
	if err != nil {
		log.Println("failed to exchange: ", err)
		return
	}
	wrap, err := chat.SealWrap(memberISK, s.kRoom)
	if err != nil {
		log.Println("failed to seal wrap: ", err)
		return
	}

	select {
	case s.handshakeOutChan <- chat.MakeReplyFrame(handshake.Sid, msgB, wrap):
		log.Println("reply sent")
	default:
		log.Println("failed to send reply frame: channel is full, dropping frame")
	}
}

func (s *Session) finishJoin(handshake chat.Handshake) error {
	if handshake.Subtype != chat.SubtypeReply {
		// normal traffic, ignore
		return nil
	}

	if !bytes.Equal(handshake.Sid, s.sid) {
		// sid does not match, this is normal when two joiners overlap, just ignore
		return nil
	}
	log.Println("reply received, joining room...")
	joinerISK, err := s.cpaceState.Finish(handshake.MsgB)
	if err != nil {
		return fmt.Errorf("failed to finish CPace: %v", err)
	}
	s.cpaceState = nil // no longer needed

	kRoom, err := chat.OpenWrap(joinerISK, handshake.Wrap)
	if err != nil {
		return fmt.Errorf("wrong password, or the room name is in use with a different password")
	}
	s.kRoom = kRoom

	// create AEAD and set it
	aead, err := chacha20poly1305.NewX(kRoom)
	if err != nil {
		return fmt.Errorf("failed to create AEAD: %v", err)
	}
	s.keyReadyChan <- aead
	s.aead = aead

	// now we can also remove the deadline
	_ = s.conn.SetReadDeadline(time.Time{})
	log.Println("room successfully joined")
	return nil
}

func (s *Session) send() error {
	// local aead copy, used to avoid a race condition. aead is only set once anyway, so this is fine
	var aeadCopy cipher.AEAD

	// set up everything needed across ticks
	var senderId [4]byte
	_, _ = rand.Read(senderId[:])

	msgNum := uint16(0)
	fragmentIndex := 0
	var payloadPieces [][]byte

	ticker := time.NewTicker(chat.Tick)
	defer ticker.Stop()

	for range ticker.C {
		// if a key is ready, set it and proceed with the tick
		select {
		case aead := <-s.keyReadyChan:
			aeadCopy = aead
		default:
		}

		// if there is a handshake frame waiting, send it and finish the tick
		select {
		case frame := <-s.handshakeOutChan:
			handshakeCell, err := frame.Encode()
			if err != nil {
				return fmt.Errorf("failed to encode handshake frame: %v", err)
			}
			_, err = s.conn.Write(handshakeCell[:])
			if err != nil {
				return fmt.Errorf("failed to write handshake frame to server: %v", err)
			}
			s.logCell(time.Now(), "up", "handshake")
			continue
		default:
		}

		// if no key is set yet, send filler frame for this tick
		if aeadCopy == nil {
			if !chat.Cover {
				continue
			}

			fillerFrame := chat.MakeFillerFrame()
			fillerCell, err := fillerFrame.Encode()
			if err != nil {
				return fmt.Errorf("failed to encode filler frame: %v", err)
			}
			_, err = s.conn.Write(fillerCell[:])
			if err != nil {
				return fmt.Errorf("failed to write filler frame to server: %v", err)
			}
			s.logCell(time.Now(), "up", "filler")
			continue
		}

		// if we reach this point, the client is handling normal traffic
		var plaintext chat.Plaintext

		// if there are no ready pieces, check if there are any new payloads queued
		if len(payloadPieces) == 0 {
			select {
			case payload := <-s.Outgoing:
				// if there is a payload, build a body and split it into pieces
				body, err := chat.BuildBody(s.name, string(payload))
				if err != nil {
					log.Println("error: failed to build body: ", err)
				}
				payloadPieces = chat.SplitBody(body)
			default:
			}

		}

		// if there are ready pieces, ready a message from them
		if len(payloadPieces) > 0 {
			plaintext = chat.Plaintext{
				Flag:          chat.FlagMessage,
				Payload:       payloadPieces[fragmentIndex],
				FragmentIndex: byte(fragmentIndex),
				Sender:        senderId,
				MsgNum:        msgNum,
			}

			// if this is the last piece, set the last flag and reset the payloadPieces slice
			if fragmentIndex == len(payloadPieces)-1 {
				plaintext.Last = true
				fragmentIndex = 0
				payloadPieces = nil
				msgNum++
			} else {
				fragmentIndex++
			}
		} else {
			if !chat.Cover {
				continue
			}
			// if there are no ready pieces, ready a dummy message
			plaintext.Flag = chat.FlagDummy
			plaintext.Sender = senderId
			plaintext.Payload = []byte(s.name)
		}

		// seal data and encode it into a cell
		frame, err := chat.SealData(aeadCopy, plaintext)
		if err != nil {
			return fmt.Errorf("failed to seal frame: %v", err)
		}
		cell, err := frame.Encode()
		if err != nil {
			return fmt.Errorf("failed to encode frame: %v", err)
		}

		// and send it
		_, err = s.conn.Write(cell[:])
		if err != nil {
			return fmt.Errorf("failed to write to server: %v", err)
		}
		s.logCell(time.Now(), "up", dataEvent(plaintext))
	}

	return nil
}
