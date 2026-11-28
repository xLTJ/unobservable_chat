package main

import (
	"bufio"
	"fmt"
	"log"
	"os"

	"github.com/xLTJ/unobservable_chat/chat"
)

func handleInput(outgoing chan []byte) error {
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		payload := []byte(scanner.Text())

		if len(payload) > chat.MessageMaxLen {
			log.Println("error: message too long")
			continue
		}

		// skip empty messages
		if len(payload) == 0 {
			continue
		}

		outgoing <- payload
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("failed to read from stdin: %v", err)
	}

	// block until client exits
	select {}
}
