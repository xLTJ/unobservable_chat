package chat

import "time"

// Tick parameter is in params_cover.go

const (
	// RoomCap is how many people can be in a room. locked due to the fixed size of downstream cells.
	// might be increased in the future
	RoomCap = 8

	// RelayDownstreamCellAmount is how many cells that gets sent downstream each tick.
	// 8 is chosen so that for a max of 7 other users, there is always one spare slot for a backlog to be drained
	RelayDownstreamCellAmount = RoomCap

	// LeaveAfterCells is how many missed cells a user has to have before they are considered left.
	LeaveAfterCells = 10 * RelayDownstreamCellAmount

	// HereWithinCells is for how many cells a newly joined user assumes that seen users were here before them
	HereWithinCells = 2 * RelayDownstreamCellAmount

	// MessageMaxLen is the maximum length of a message
	MessageMaxLen = 4096

	// FragmentsMax is the maximum number of fragments a message can have
	FragmentsMax = 10

	// DisplayNameMaxLen is the maximum length of a display name
	DisplayNameMaxLen = 32

	// CellSize is the total fixed length of a cell.
	// 478 is chosen due to being largest app cell that is always one Tor relay cell, following tests
	CellSize = 478

	// JoinTimeout is how long a joiner waits for a reply before giving up.
	// equal to 10 seconds, left long due to Tor being very... unpredicable time-wise
	JoinTimeout = 10 * time.Second

	// DefaultPort is the default port for the relay. Arbitrary, can be whatever.
	DefaultPort = "9735"

	// DefaultSocksAddress is the default socks proxy address.
	DefaultSocksAddress = "127.0.0.1:9052"
)
