package main

import (
	"encoding/binary"
	"strings"

	uc "github.com/unicorn-engine/unicorn/bindings/go/unicorn"
)

func FindLDARGuardFunctions(m *MachOBinary) []FuncRange {
	funcs := m.GetFunctions()
	var results []FuncRange

	textSec := m.FindSection("__text")
	if textSec == nil || len(textSec.Data) < 4 {
		return nil
	}

	ldarAddrs := make(map[uint64]bool)
	data := textSec.Data
	for i := 0; i <= len(data)-4; i += 4 {
		w := uint32(data[i]) | uint32(data[i+1])<<8 | uint32(data[i+2])<<16 | uint32(data[i+3])<<24
		if w&0xFFFFFC00 == 0x88DFFC00 || w&0xFFFFFC00 == 0xC8DFFC00 {
			ldarAddrs[textSec.Addr+uint64(i)] = true
		}
	}

	for _, f := range funcs {
		for addr := range ldarAddrs {
			if addr >= f.Start && addr < f.End {
				results = append(results, f)
				break
			}
		}
	}
	return results
}

func UnicornDecryptLDARFunctions(m *MachOBinary, ldarFuncs []FuncRange) ([]DecryptedString, map[uint64]byte) {
	if len(ldarFuncs) == 0 {
		return nil, nil
	}

	engine, err := NewUnicornEngine(m)
	if err != nil {
		return nil, nil
	}
	defer engine.Close()

	allWrites := make(map[uint64]byte)
	bssSection := m.FindSection("__bss")

	for _, fn := range ldarFuncs {
		if fn.End-fn.Start > 0x800000 {
			continue
		}

		engine.dataWrites = make(map[uint64]byte)

		if bssSection != nil {
			guardScan := WalkInstructions(m, fn.Start, fn.Start+40*4)
			for i := 0; i < len(guardScan)-2; i++ {
				if guardScan[i].Mnemonic == "ADRP" {
					page := uint64(guardScan[i].Op1Imm)
					for j := i + 1; j < i+3 && j < len(guardScan); j++ {
						if guardScan[j].Mnemonic == "ADD" && guardScan[j].Op2Type == OpImm {
							addr := page + uint64(guardScan[j].Op2Imm)
							if addr >= bssSection.Addr && addr < bssSection.Addr+bssSection.Size {
								zeros := make([]byte, 4)
								engine.mu.MemWrite(addr, zeros)
							}
						}
					}
				}
			}
		}

		sp := engine.stackBase + engine.stackSize - 16
		engine.mu.RegWrite(uc.ARM64_REG_SP, sp)
		engine.mu.RegWrite(uc.ARM64_REG_X29, sp)
		engine.mu.RegWrite(uc.ARM64_REG_LR, 0)

		maxInsns := uint64(500000000)

		blHook, _ := engine.mu.HookAdd(uc.HOOK_CODE, func(mu uc.Unicorn, addr uint64, size uint32) {
			if size != 4 {
				return
			}
			raw := m.ReadUint32(addr)
			if raw&0xFC000000 == 0x94000000 {
				imm26 := int32(raw&0x03FFFFFF) << 2
				if imm26&(1<<27) != 0 {
					imm26 |= ^int32(0x0FFFFFFF)
				}
				target := uint64(int64(addr) + int64(imm26))
				if target < m.TextStart || target >= m.TextEnd {
					mu.RegWrite(uc.ARM64_REG_PC, addr+4)
				}
			}
			if raw&0xFFFFFC1F == 0xD63F0000 {
				mu.RegWrite(uc.ARM64_REG_PC, addr+4)
			}
		}, fn.Start, fn.End)

		fnSize := fn.End - fn.Start
		timeout := uint64(30000000)
		if fnSize > 5000 {
			timeout = 300000000
		}
		err := engine.mu.StartWithOptions(fn.Start, 0, &uc.UcOptions{
			Timeout: timeout,
			Count:   maxInsns,
		})

		if blHook != 0 {
			engine.mu.HookDel(blHook)
		}
		_ = err

		for addr, val := range engine.dataWrites {
			if existing, ok := allWrites[addr]; ok {
				if AsciiScore(val) <= AsciiScore(existing) {
					allWrites[addr] = val
				}
			} else {
				allWrites[addr] = val
			}
		}

		for _, sec := range m.Sections {
			if strings.Contains(strings.ToLower(sec.Name), "data") && len(sec.Data) > 0 {
				engine.mu.MemWrite(sec.Addr, sec.Data)
			}
		}
	}

	var results []DecryptedString
	if len(allWrites) == 0 {
		return nil, nil
	}

	type region struct {
		start uint64
		bytes []byte
	}

	addrs := make([]uint64, 0, len(allWrites))
	for a := range allWrites {
		addrs = append(addrs, a)
	}
	sortUint64s(addrs)

	var regions []region
	if len(addrs) > 0 {
		cur := region{start: addrs[0], bytes: []byte{allWrites[addrs[0]]}}
		for i := 1; i < len(addrs); i++ {
			if addrs[i] == cur.start+uint64(len(cur.bytes)) {
				cur.bytes = append(cur.bytes, allWrites[addrs[i]])
			} else {
				if len(cur.bytes) >= 2 {
					regions = append(regions, cur)
				}
				cur = region{start: addrs[i], bytes: []byte{allWrites[addrs[i]]}}
			}
		}
		if len(cur.bytes) >= 2 {
			regions = append(regions, cur)
		}
	}

	plainMap := make(map[uint64]byte)
	for addr, val := range allWrites {
		if val >= 0x20 && val <= 0x7E || val == 0 || val == '\n' || val == '\r' || val == '\t' {
			plainMap[addr] = val
		}
	}
	for _, reg := range regions {
		strs := extractCStrings(reg.bytes)
		for _, s := range strs {
			if len(s.data) < 2 {
				continue
			}
			isPrintable := true
			for _, b := range s.data {
				if b < 0x20 && b != '\n' && b != '\r' && b != '\t' {
					isPrintable = false
					break
				}
			}
			if !isPrintable {
				continue
			}

			addr := reg.start + uint64(s.offset)
			results = append(results, DecryptedString{
				RecordVA:  0,
				CStrVA:    addr,
				ByteLen:   len(s.data),
				Encoding:  "utf-8",
				Plaintext: string(s.data),
			})
			for i, b := range s.data {
				plainMap[addr+uint64(i)] = b
			}
		}
	}

	return results, plainMap
}

func sortUint64s(s []uint64) {
	for i := 1; i < len(s); i++ {
		key := s[i]
		j := i - 1
		for j >= 0 && s[j] > key {
			s[j+1] = s[j]
			j--
		}
		s[j+1] = key
	}
}

func FindBSSGuardAddrs(m *MachOBinary, fn FuncRange) []uint64 {
	bss := m.FindSection("__bss")
	if bss == nil {
		return nil
	}
	maxScan := fn.Start + 30*4
	if maxScan > fn.End {
		maxScan = fn.End
	}
	insns := WalkInstructions(m, fn.Start, maxScan)
	var guards []uint64
	for i := 0; i < len(insns)-2; i++ {
		if insns[i].Mnemonic != "ADRP" {
			continue
		}
		page := uint64(insns[i].Op1Imm)
		for j := i + 1; j < i+3 && j < len(insns); j++ {
			if insns[j].Mnemonic == "ADD" && insns[j].Op2Type == OpImm {
				addr := page + uint64(insns[j].Op2Imm)
				if addr >= bss.Addr && addr < bss.Addr+bss.Size {
					off, ok := m.AddrToOffset(addr)
					if ok {
						val := binary.LittleEndian.Uint32(m.RawData[off : off+4])
						if val == 0 {
							guards = append(guards, addr)
						}
					}
				}
			}
		}
	}
	return guards
}
