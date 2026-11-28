package main

import "charm.land/lipgloss/v2"

var (
	statusStyle = lipgloss.NewStyle().MarginBottom(statusMarginBottom)

	statusNameStyle = lipgloss.NewStyle().Bold(true)

	systemStyle = lipgloss.NewStyle().Faint(true)

	nameStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("5"))

	ownNameStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("1"))

	inputFocusedCursorLineStyle = lipgloss.NewStyle()
)
