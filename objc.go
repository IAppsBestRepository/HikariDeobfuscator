package main

import (
	"encoding/binary"
	"strings"
)

type FCOCall struct {
	CallVA uint64
	Kind   string
	Symbol string
}

type AntiDebugSite struct {
	VA         uint64
	Kind       string
	SyscallNum int
}

var fcoTargets = []struct {
	Symbol string
	Kind   string
}{
	{"_dlsym", "dlsym"},
	{"_dlopen", "dlopen"},
	{"_objc_getClass", "objc_getClass"},
	{"_sel_registerName", "sel_registerName"},
	{"_NSClassFromString", "NSClassFromString"},
	{"_NSSelectorFromString", "NSSelectorFromString"},
}

func ResolveFCOCalls(m *MachOBinary) []FCOCall {
	targetAddrs := make(map[uint64]string)
	for _, ft := range fcoTargets {
		if addr, ok := m.FindSymbol(ft.Symbol); ok && addr != 0 {
			targetAddrs[addr] = ft.Kind
		}
	}
	if len(targetAddrs) == 0 {
		return nil
	}

	textSec := m.FindSection("__text")
	if textSec == nil || len(textSec.Data) < 4 {
		return nil
	}

	blSites := make(map[uint64]string)
	for off := 0; off+4 <= len(textSec.Data); off += 4 {
		raw := binary.LittleEndian.Uint32(textSec.Data[off : off+4])
		if raw>>26 != 0x25 {
			continue
		}
		callVA := textSec.Addr + uint64(off)
		imm26 := int64(raw & 0x3FFFFFF)
		if imm26 >= 0x2000000 {
			imm26 -= 0x4000000
		}
		targetVA := callVA + uint64(imm26*4)
		if kind, ok := targetAddrs[targetVA]; ok {
			blSites[callVA] = kind
		}
	}

	if len(blSites) == 0 {
		return nil
	}

	funcs := m.GetFunctions()
	var results []FCOCall

	for _, fn := range funcs {
		insns := WalkInstructions(m, fn.Start, fn.End)
		for i, insn := range insns {
			kind, ok := blSites[insn.Addr]
			if !ok {
				continue
			}
			addr, found := backtraceX0(m, insns, i)
			if !found {
				continue
			}
			s := m.ReadCString(addr, 256)
			if len(s) == 0 {
				continue
			}
			results = append(results, FCOCall{
				CallVA: insn.Addr,
				Kind:   kind,
				Symbol: s,
			})
		}
	}

	return results
}

func backtraceX0(m *MachOBinary, insns []Instruction, callIdx int) (uint64, bool) {
	regs := make(map[int]uint64)
	start := callIdx - 24
	if start < 0 {
		start = 0
	}

	for i := start; i < callIdx; i++ {
		insn := insns[i]
		mn := insn.Mnemonic

		switch mn {
		case "ADRP":
			if insn.Op0Type == OpReg && insn.Op0Reg >= 0 && insn.Op0Reg <= 30 {
				regs[insn.Op0Reg] = uint64(insn.Op1Imm)
			}

		case "ADR", "ADRL":
			if insn.Op0Type == OpReg && insn.Op0Reg >= 0 && insn.Op0Reg <= 30 {
				regs[insn.Op0Reg] = uint64(insn.Op1Imm)
			}

		case "ADD":
			if insn.Op0Type == OpReg && insn.Op1Type == OpReg && insn.Op2Type == OpImm {
				if base, ok := regs[insn.Op1Reg]; ok {
					regs[insn.Op0Reg] = base + uint64(insn.Op2Imm)
				} else {
					delete(regs, insn.Op0Reg)
				}
			} else if insn.Op0Type == OpReg {
				delete(regs, insn.Op0Reg)
			}

		case "MOV":
			if insn.Op0Type == OpReg && insn.Op1Type == OpReg {
				if val, ok := regs[insn.Op1Reg]; ok {
					regs[insn.Op0Reg] = val
				} else {
					delete(regs, insn.Op0Reg)
				}
			} else if insn.Op0Type == OpReg && insn.Op1Type == OpImm {
				regs[insn.Op0Reg] = uint64(insn.Op1Imm)
			} else if insn.Op0Type == OpReg {
				delete(regs, insn.Op0Reg)
			}

		case "LDR", "LDUR":
			if insn.Op0Type == OpReg && insn.Op1Type == OpMem {
				if base, ok := regs[insn.Op1Reg]; ok {
					addr := base + uint64(insn.Op1Imm)
					ptr := m.ReadUint64(addr)
					if ptr != 0 {
						regs[insn.Op0Reg] = ptr
					} else {
						delete(regs, insn.Op0Reg)
					}
				} else {
					delete(regs, insn.Op0Reg)
				}
			} else if insn.Op0Type == OpReg {
				delete(regs, insn.Op0Reg)
			}

		default:
			if insn.Op0Type == OpReg && insn.Op0Reg >= 0 && insn.Op0Reg <= 30 {
				if !isNonDestMnemonicObjc(mn) {
					delete(regs, insn.Op0Reg)
				}
			}
		}
	}

	if addr, ok := regs[0]; ok {
		return addr, true
	}
	return 0, false
}

func isNonDestMnemonicObjc(mn string) bool {
	switch mn {
	case "CMP", "CMN", "TST",
		"B", "BL", "BR", "BLR", "RET",
		"CBZ", "CBNZ", "TBZ", "TBNZ",
		"STR", "STUR", "STRB", "STURB", "STRH", "STURH", "STP",
		"NOP", "DMB", "ISB", "DSB":
		return true
	}
	return strings.HasPrefix(mn, "B.")
}

func DetectAntiDebug(m *MachOBinary) []AntiDebugSite {
	textSec := m.FindSection("__text")
	if textSec == nil || len(textSec.Data) < 4 {
		return nil
	}

	antiDebugSyscalls := map[int]string{
		26:  "ptrace",
		202: "sysctl",
	}

	var sites []AntiDebugSite

	for off := 0; off+4 <= len(textSec.Data); off += 4 {
		b := textSec.Data[off : off+4]
		if b[0] != 0x01 || b[3] != 0xD4 {
			continue
		}
		svcVA := textSec.Addr + uint64(off)

		lookback := 12
		startOff := off - lookback*4
		if startOff < 0 {
			startOff = 0
		}
		startVA := textSec.Addr + uint64(startOff)
		insns := WalkInstructions(m, startVA, svcVA)

		for i := len(insns) - 1; i >= 0; i-- {
			insn := insns[i]
			if insn.Mnemonic != "MOV" && insn.Mnemonic != "MOVZ" {
				continue
			}
			if insn.Op0Type != OpReg || insn.Op0Reg != 16 {
				continue
			}
			if insn.Op1Type != OpImm {
				continue
			}
			sysNum := int(insn.Op1Imm)
			if kind, ok := antiDebugSyscalls[sysNum]; ok {
				sites = append(sites, AntiDebugSite{
					VA:         svcVA,
					Kind:       kind,
					SyscallNum: sysNum,
				})
			}
			break
		}
	}

	return sites
}

func GenerateAntiDebugPatches(m *MachOBinary, sites []AntiDebugSite) []Patch {
	textSec := m.FindSection("__text")
	if textSec == nil {
		return nil
	}

	nop := EncodeNOP()
	var patches []Patch

	for _, site := range sites {
		svcOff, ok := m.AddrToOffset(site.VA)
		if !ok {
			continue
		}
		origSVC := make([]byte, 4)
		copy(origSVC, m.RawData[svcOff:svcOff+4])
		patches = append(patches, Patch{
			FileOffset: svcOff,
			Original:   origSVC,
			Patched:    nop,
			Desc:       "NOP SVC #0x80 (" + site.Kind + ")",
		})

		lookback := 12
		startVA := site.VA - uint64(lookback)*4
		if startVA < textSec.Addr {
			startVA = textSec.Addr
		}
		insns := WalkInstructions(m, startVA, site.VA)

		for i := len(insns) - 1; i >= 0; i-- {
			insn := insns[i]
			if insn.Mnemonic != "MOV" && insn.Mnemonic != "MOVZ" {
				continue
			}
			if insn.Op0Type != OpReg || insn.Op0Reg != 16 {
				continue
			}
			if insn.Op1Type != OpImm {
				continue
			}
			if int(insn.Op1Imm) != site.SyscallNum {
				continue
			}
			movOff, ok := m.AddrToOffset(insn.Addr)
			if !ok {
				break
			}
			origMOV := make([]byte, 4)
			copy(origMOV, m.RawData[movOff:movOff+4])
			patches = append(patches, Patch{
				FileOffset: movOff,
				Original:   origMOV,
				Patched:    nop,
				Desc:       "NOP MOV X16, #" + strings.TrimLeft(string(rune('0'+site.SyscallNum/100)), "0") + " (" + site.Kind + ")",
			})
			break
		}
	}

	return patches
}

func DetectAntiHook(m *MachOBinary) []uint64 {
	var callSites []uint64

	ahAddr, ahFound := m.FindSymbol("_AHCallBack")
	if !ahFound {
		ahAddr, ahFound = m.FindSymbol("AHCallBack")
	}

	if ahFound && ahAddr != 0 {
		textSec := m.FindSection("__text")
		if textSec != nil && len(textSec.Data) >= 4 {
			for off := 0; off+4 <= len(textSec.Data); off += 4 {
				raw := binary.LittleEndian.Uint32(textSec.Data[off : off+4])
				if raw>>26 != 0x25 {
					continue
				}
				callVA := textSec.Addr + uint64(off)
				imm26 := int64(raw & 0x3FFFFFF)
				if imm26 >= 0x2000000 {
					imm26 -= 0x4000000
				}
				targetVA := callVA + uint64(imm26*4)
				if targetVA == ahAddr {
					callSites = append(callSites, callVA)
				}
			}
		}
	}

	for name, addr := range m.Symbols {
		if strings.HasPrefix(name, "_AntiRebindSymbol_") || strings.HasPrefix(name, "AntiRebindSymbol_") {
			if addr != 0 {
				callSites = append(callSites, addr)
			}
		}
	}

	return callSites
}

func GenerateAntiHookPatches(m *MachOBinary, sites []uint64) []Patch {
	nop := EncodeNOP()
	var patches []Patch

	for _, va := range sites {
		off, ok := m.AddrToOffset(va)
		if !ok {
			continue
		}
		if off+4 > uint64(len(m.RawData)) {
			continue
		}
		orig := make([]byte, 4)
		copy(orig, m.RawData[off:off+4])
		patches = append(patches, Patch{
			FileOffset: off,
			Original:   orig,
			Patched:    nop,
			Desc:       "NOP anti-hook call",
		})
	}

	return patches
}
