package model

import "time"

type Server struct {
	ID, Name, Address, Username, Group, KeyPath string
	Port                                        int
	Password                                    string `json:"-"`
	KeyPassphrase                               string `json:"-"`
	Tags                                        []string
	Enabled                                     bool
}
type TaskResult struct {
	ServerID, ServerName, Address, Status, Output, Error string
	ExitCode                                             int
	StartedAt, FinishedAt                                time.Time
}
type Task struct {
	ID, Name, Command, Status string
	Total, Success, Failed    int
	StartedAt, FinishedAt     time.Time
	Results                   []TaskResult
}
type Metric struct {
	At                                                         time.Time
	CPUPercent, MemoryPercent, SwapPercent, DiskPercent, Load1 float64
	RXBytes, TXBytes                                           uint64
	Uptime                                                     string
}
type Inspection struct {
	ServerID, ServerName, Address, OS, Kernel, Hostname   string
	CPU, Memory, Disk, Inodes, Load, FailedUnits, Updates string
	Warnings                                              []string
	CollectedAt                                           time.Time
}
