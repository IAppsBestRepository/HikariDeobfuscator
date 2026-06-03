package main

import (
	"fmt"
	"strings"

	uc "github.com/unicorn-engine/unicorn/bindings/go/unicorn"
)

type UnicornEngine struct {
	mu         uc.Unicorn
	binary     *MachOBinary
	dataWrites map[uint64]byte
	mapped     map[uint64]bool
	stackBase  uint64
	stackSize  uint64
}

func NewUnicornEngine(m *MachOBinary) (*UnicornEngine, error) {
	mu, err := uc.NewUnicorn(uc.ARCH_ARM64, uc.MODE_ARM)
	if err != nil {
		return nil, fmt.Errorf("uc.NewUnicorn: %w", err)
	}

	u := &UnicornEngine{
		mu:         mu,
		binary:     m,
		dataWrites: make(map[uint64]byte),
		mapped:     make(map[uint64]bool),
		stackBase:  0x7F00000000,
		stackSize:  2 * 1024 * 1024,
	}

	for _, sec := range m.Sections {
		if sec.Size == 0 {
			continue
		}
		base := pageAlign(sec.Addr)
		end := pageAlignUp(sec.Addr + sec.Size)
		for pg := base; pg < end; pg += 0x4000 {
			if u.mapped[pg] {
				continue
			}
			if err := mu.MemMap(pg, 0x4000); err != nil {
				mu.Close()
				return nil, fmt.Errorf("MemMap section %s page 0x%x: %w", sec.Name, pg, err)
			}
			u.mapped[pg] = true
		}
		if len(sec.Data) > 0 {
			if err := mu.MemWrite(sec.Addr, sec.Data); err != nil {
				mu.Close()
				return nil, fmt.Errorf("MemWrite section %s: %w", sec.Name, err)
			}
		}
	}

	if err := mu.MemMap(u.stackBase, u.stackSize); err != nil {
		mu.Close()
		return nil, fmt.Errorf("MemMap stack: %w", err)
	}

	sp := u.stackBase + u.stackSize - 16
	if err := mu.RegWrite(uc.ARM64_REG_SP, sp); err != nil {
		mu.Close()
		return nil, fmt.Errorf("RegWrite SP: %w", err)
	}

	_, err = mu.HookAdd(uc.HOOK_MEM_WRITE, func(mu uc.Unicorn, access int, addr uint64, size int, value int64) {
		if u.isDataSection(addr) {
			for i := 0; i < size; i++ {
				u.dataWrites[addr+uint64(i)] = byte(value >> (8 * i))
			}
		}
	}, 1, 0)
	if err != nil {
		mu.Close()
		return nil, fmt.Errorf("HookAdd MEM_WRITE: %w", err)
	}

	_, err = mu.HookAdd(
		uc.HOOK_MEM_UNMAPPED,
		func(mu uc.Unicorn, access int, addr uint64, size int, value int64) bool {
			base := pageAlign(addr)
			mapSize := uint64(0x4000)
			if u.mapped[base] {
				return true
			}
			if err := mu.MemMap(base, mapSize); err != nil {
				return false
			}
			u.mapped[base] = true
			off, ok := u.binary.AddrToOffset(addr)
			if ok {
				secEnd := base + mapSize
				readLen := secEnd - addr
				if addr+readLen > uint64(len(u.binary.RawData))+off-(addr-base) {
					return true
				}
				data := u.binary.ReadBytes(base, int(mapSize))
				if data != nil {
					mu.MemWrite(base, data)
				}
			}
			return true
		}, 1, 0)
	if err != nil {
		mu.Close()
		return nil, fmt.Errorf("HookAdd MEM_UNMAPPED: %w", err)
	}

	return u, nil
}

func (u *UnicornEngine) isDataSection(addr uint64) bool {
	for _, sec := range u.binary.Sections {
		name := strings.ToLower(sec.Name)
		if strings.Contains(name, "data") || strings.Contains(name, "bss") {
			if addr >= sec.Addr && addr < sec.Addr+sec.Size {
				return true
			}
		}
	}
	return false
}

func (u *UnicornEngine) EmulateFunction(startAddr, endAddr uint64, maxInsns uint64) error {
	sp := u.stackBase + u.stackSize - 16
	if err := u.mu.RegWrite(uc.ARM64_REG_SP, sp); err != nil {
		return fmt.Errorf("RegWrite SP: %w", err)
	}
	u.dataWrites = make(map[uint64]byte)

	err := u.mu.StartWithOptions(startAddr, endAddr, &uc.UcOptions{
		Timeout: 5000000,
		Count:   maxInsns,
	})
	if err != nil {
		if ucErr, ok := err.(uc.UcError); ok && int(ucErr) == uc.ERR_FETCH_UNMAPPED {
			return nil
		}
		return err
	}
	return nil
}

func (u *UnicornEngine) EmulateDecryptionStub(funcStart uint64, encAddr uint64, decAddr uint64, length int) ([]byte, error) {
	guardAddr := u.findGuardAddr(funcStart)
	if guardAddr != 0 {
		zeros := make([]byte, 4)
		u.mu.MemWrite(guardAddr, zeros)
	}

	encData := u.binary.ReadBytes(encAddr, length)
	if encData != nil {
		if err := u.mu.MemWrite(encAddr, encData); err != nil {
			return nil, fmt.Errorf("MemWrite encAddr: %w", err)
		}
	}

	zeros := make([]byte, length)
	if err := u.mu.MemWrite(decAddr, zeros); err != nil {
		return nil, fmt.Errorf("MemWrite decAddr: %w", err)
	}

	if err := u.EmulateFunction(funcStart, 0, 500000); err != nil {
		return nil, fmt.Errorf("EmulateFunction: %w", err)
	}

	result, err := u.mu.MemRead(decAddr, uint64(length))
	if err != nil {
		return nil, fmt.Errorf("MemRead decAddr: %w", err)
	}
	return result, nil
}

func (u *UnicornEngine) findGuardAddr(funcStart uint64) uint64 {
	code := u.binary.ReadBytes(funcStart, 256)
	if code == nil {
		return 0
	}
	for i := 0; i+3 < len(code); i += 4 {
		insn := uint32(code[i]) | uint32(code[i+1])<<8 | uint32(code[i+2])<<16 | uint32(code[i+3])<<24
		if insn&0xBF000000 == 0xB9000000 {
			rt := insn & 0x1F
			rn := (insn >> 5) & 0x1F
			imm12 := (insn >> 10) & 0xFFF
			if rt == 31 || rn == 31 {
				continue
			}
			_ = imm12
			_ = rn
			_ = rt
		}

		if insn&0x9F000000 == 0x90000000 {
			immHi := (insn >> 5) & 0x7FFFF
			immLo := (insn >> 29) & 0x3
			imm := (uint64(immHi) << 2) | uint64(immLo)
			if imm&(1<<20) != 0 {
				imm |= 0xFFFFFFFFFFE00000
			}
			pc := funcStart + uint64(i)
			page := (pc & ^uint64(0xFFF)) + (imm << 12)

			if i+7 < len(code) {
				next := uint32(code[i+4]) | uint32(code[i+5])<<8 | uint32(code[i+6])<<16 | uint32(code[i+7])<<24
				if next&0xBFC00000 == 0xB9400000 {
					imm12 := ((next >> 10) & 0xFFF) << 2
					guardCandidate := page + uint64(imm12)
					if u.binary.IsInSection(guardCandidate, "data", "bss") {
						return guardCandidate
					}
				}
				if next&0xBFC00000 == 0xB9000000 {
					imm12 := ((next >> 10) & 0xFFF) << 2
					guardCandidate := page + uint64(imm12)
					if u.binary.IsInSection(guardCandidate, "data", "bss") {
						return guardCandidate
					}
				}
			}
		}
	}
	return 0
}

func (u *UnicornEngine) ReadMemory(addr uint64, size int) ([]byte, error) {
	return u.mu.MemRead(addr, uint64(size))
}

func (u *UnicornEngine) GetDataWrites() map[uint64]byte {
	return u.dataWrites
}

func (u *UnicornEngine) Close() {
	if u.mu != nil {
		u.mu.Close()
		u.mu = nil
	}
}

func pageAlign(addr uint64) uint64 {
	return addr & ^uint64(0x3FFF)
}

func pageAlignUp(size uint64) uint64 {
	return (size + 0x3FFF) & ^uint64(0x3FFF)
}
