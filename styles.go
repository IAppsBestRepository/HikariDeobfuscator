package main

import "github.com/charmbracelet/lipgloss"

var (
	headerStyle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#7c3aed"))
	titleStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#6366f1"))
	successStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#22c55e")).Bold(true)
	errorStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("#ef4444")).Bold(true)
	warnStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("#f59e0b"))
	dimStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("#525252"))
	accentStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("#06b6d4"))
	labelStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("#8b5cf6")).Width(18)
	valueStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("#e4e4e7"))
	codeStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("#06b6d4"))
	borderStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("#3f3f46"))
	passOK       = lipgloss.NewStyle().Foreground(lipgloss.Color("#22c55e"))
	passFail     = lipgloss.NewStyle().Foreground(lipgloss.Color("#ef4444"))
	passSkip     = lipgloss.NewStyle().Foreground(lipgloss.Color("#525252"))
)
