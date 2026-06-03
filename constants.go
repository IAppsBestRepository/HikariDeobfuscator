package main

import (
	"encoding/binary"
	"strings"
)

type loadOrigin struct {
	addr  uint64
	width int
}

func DecryptConstants(m *MachOBinary) []ConstantPair {
	var results []ConstantPair
	dataSections := []string{"__data", "__data_const", "__bss", "__const"}
	funcs := m.GetFunctions()

	for _, fn := range funcs {
		insns := WalkInstructions(m, fn.Start, fn.End)
		if len(insns) == 0 {
			continue
		}

		origins := make(map[int]loadOrigin)
		emu := NewEmulator(m, nil)

		for _, ins := range insns {
			mn := strings.ToUpper(ins.Mnemonic)

			if isTerminator(mn) {
				origins = make(map[int]loadOrigin)
				for i := 0; i < 33; i++ {
					if emu.Regs[i].Tag != TagAddr {
						emu.Regs[i] = RegValue{}
					}
				}
				continue
			}

			prevRegs := make([]RegValue, 33)
			copy(prevRegs[:], emu.Regs[:])

			emu.Step(ins)

			if ins.Op0Type == OpReg && ins.Op0Reg >= 0 && ins.Op0Reg <= 30 {
				d := ins.Op0Reg

				if (mn == "LDR" || mn == "LDUR" || mn == "LDRSW") && ins.Op1Type == OpMem {
					base := ins.Op1Reg
					if base >= 0 && base <= 32 {
						baseVal := prevRegs[base]
						if baseVal.Tag == TagAddr {
							cell := uint64(int64(baseVal.Val) + ins.Op1Imm)
							if m.IsInSection(cell, dataSections...) {
								raw := binary.LittleEndian.Uint32(ins.RawBytes[:])
								sf := (raw >> 30) & 1
								w := 4
								if sf == 1 {
									w = 8
								}
								if mn == "LDRSW" {
									w = 4
								}
								origins[d] = loadOrigin{addr: cell, width: w}
								continue
							}
						}
					}
					delete(origins, d)
					continue
				}

				if mn == "MOV" {
					if ins.Op1Type == OpReg && ins.Op1Reg >= 0 && ins.Op1Reg <= 30 {
						if o, ok := origins[ins.Op1Reg]; ok {
							origins[d] = o
						} else {
							delete(origins, d)
						}
					} else {
						delete(origins, d)
					}
					continue
				}

				if isLogicalOp(mn) {
					var src1Reg, src2Reg int
					src1Reg = -1
					src2Reg = -1
					if ins.Op1Type == OpReg && ins.Op1Reg >= 0 && ins.Op1Reg <= 30 {
						src1Reg = ins.Op1Reg
					}
					if ins.Op2Type == OpReg && ins.Op2Reg >= 0 && ins.Op2Reg <= 30 {
						src2Reg = ins.Op2Reg
					}

					o1, has1 := loadOrigin{}, false
					o2, has2 := loadOrigin{}, false
					if src1Reg >= 0 {
						o1, has1 = origins[src1Reg]
					}
					if src2Reg >= 0 {
						o2, has2 = origins[src2Reg]
					}

					if has1 && has2 && o1.addr != o2.addr {
						delete(origins, d)
						emitConstantResult(m, ins, o1, o2, dataSections, &results)
						continue
					}

					if has1 || has2 {
						if has1 {
							origins[d] = o1
						} else {
							origins[d] = o2
						}
					} else {
						delete(origins, d)
					}
					continue
				}

				if mn == "MVN" {
					if ins.Op1Type == OpReg && ins.Op1Reg >= 0 && ins.Op1Reg <= 30 {
						if o, ok := origins[ins.Op1Reg]; ok {
							origins[d] = o
							continue
						}
					}
					delete(origins, d)
					continue
				}

				switch mn {
				case "ADRP", "ADR", "ADRL", "ADD", "SUB":
				case "MOVZ", "MOVK", "MOVN":
					delete(origins, d)
				default:
					if !isNonDestMnemonic(mn) {
						delete(origins, d)
					}
				}
			}
		}
	}

	return results
}

func isLogicalOp(mn string) bool {
	switch mn {
	case "AND", "ANDS", "ORR", "EOR", "ORN", "EON", "BIC", "BICS":
		return true
	}
	return false
}

func emitConstantResult(m *MachOBinary, ins Instruction, o1, o2 loadOrigin, dataSections []string, results *[]ConstantPair) {
	eAddr := o1.addr
	kAddr := o2.addr

	if !m.IsInSection(eAddr, dataSections...) || !m.IsInSection(kAddr, dataSections...) {
		return
	}

	width := o1.width
	if o2.width > width {
		width = o2.width
	}

	raw := binary.LittleEndian.Uint32(ins.RawBytes[:])
	sf := (raw >> 31) & 1
	if sf == 1 && width < 8 {
		width = 8
	}
	if sf == 0 && width > 4 {
		width = 4
	}

	var eVal, kVal uint64
	if width == 8 {
		eVal = m.ReadUint64(eAddr)
		kVal = m.ReadUint64(kAddr)
	} else {
		eVal = uint64(m.ReadUint32(eAddr))
		kVal = uint64(m.ReadUint32(kAddr))
	}

	if eVal == 0 && kVal == 0 {
		return
	}

	mask := uint64(0xFFFFFFFF)
	if width == 8 {
		mask = 0xFFFFFFFFFFFFFFFF
	}
	recovered := (eVal ^ kVal) & mask

	*results = append(*results, ConstantPair{
		CallSiteVA: ins.Addr,
		EVA:        eAddr,
		KVA:        kAddr,
		Width:      width,
		EValue:     eVal,
		KValue:     kVal,
		Recovered:  recovered,
	})
}

func DecryptInlineConstants(m *MachOBinary) []ConstantPair {
	var results []ConstantPair
	funcs := m.GetFunctions()

	for _, fn := range funcs {
		insns := WalkInstructions(m, fn.Start, fn.End)
		type immReg struct {
			val uint64
			set bool
		}
		regs := make(map[int]immReg)

		for _, ins := range insns {
			mn := ins.Mnemonic
			if isTerminator(mn) {
				regs = make(map[int]immReg)
				continue
			}
			if ins.Op0Type != OpReg || ins.Op0Reg < 0 || ins.Op0Reg > 30 {
				continue
			}
			d := ins.Op0Reg

			switch mn {
			case "MOV", "MOVZ":
				if ins.Op1Type == OpImm {
					regs[d] = immReg{val: uint64(ins.Op1Imm), set: true}
				} else {
					delete(regs, d)
				}
			case "MOVK":
				if ins.Op1Type == OpImm {
					imm16 := uint64(ins.Op1Imm) & 0xFFFF
					shift := uint64(0)
					if ins.Op2Type == OpImm {
						shift = uint64(ins.Op2Imm)
					}
					if r, ok := regs[d]; ok && r.set {
						mask := uint64(0xFFFF) << shift
						regs[d] = immReg{val: (r.val &^ mask) | (imm16 << shift), set: true}
					} else {
						regs[d] = immReg{val: imm16 << shift, set: true}
					}
				}
			case "MOVN":
				if ins.Op1Type == OpImm {
					imm := uint64(ins.Op1Imm) & 0xFFFF
					shift := uint64(0)
					if ins.Op2Type == OpImm {
						shift = uint64(ins.Op2Imm)
					}
					regs[d] = immReg{val: ^(imm << shift), set: true}
				} else {
					delete(regs, d)
				}
			case "EOR":
				if ins.Op1Type == OpReg && ins.Op1Reg >= 0 && ins.Op1Reg <= 30 &&
					ins.Op2Type == OpReg && ins.Op2Reg >= 0 && ins.Op2Reg <= 30 {
					r1, ok1 := regs[ins.Op1Reg]
					r2, ok2 := regs[ins.Op2Reg]
					if ok1 && r1.set && ok2 && r2.set {
						recovered := r1.val ^ r2.val
						if recovered != 0 {
							raw := binary.LittleEndian.Uint32(ins.RawBytes[:])
							sf := (raw >> 31) & 1
							width := 4
							if sf == 1 {
								width = 8
							}
							results = append(results, ConstantPair{
								CallSiteVA: ins.Addr,
								EVA:        0,
								KVA:        0,
								Width:      width,
								EValue:     r1.val,
								KValue:     r2.val,
								Recovered:  recovered,
							})
						}
						regs[d] = immReg{val: r1.val ^ r2.val, set: true}
					} else {
						delete(regs, d)
					}
				} else if ins.Op1Type == OpReg && ins.Op1Reg >= 0 && ins.Op1Reg <= 30 && ins.Op2Type == OpImm {
					r1, ok1 := regs[ins.Op1Reg]
					if ok1 && r1.set {
						k := uint64(ins.Op2Imm)
						recovered := r1.val ^ k
						if recovered != 0 {
							raw := binary.LittleEndian.Uint32(ins.RawBytes[:])
							sf := (raw >> 31) & 1
							width := 4
							if sf == 1 {
								width = 8
							}
							results = append(results, ConstantPair{
								CallSiteVA: ins.Addr,
								Width:      width,
								EValue:     r1.val,
								KValue:     k,
								Recovered:  recovered,
							})
						}
						regs[d] = immReg{val: r1.val ^ k, set: true}
					} else {
						delete(regs, d)
					}
				} else {
					delete(regs, d)
				}
			default:
				if !isNonDestMnemonic(mn) && mn != "ADD" && mn != "SUB" && mn != "ADRP" {
					delete(regs, d)
				}
			}
		}
	}
	return results
}

func ResolveIndirectBranchesDirectScan(m *MachOBinary) []IndirectBranchSite {
	textSec := m.FindSection("__text")
	if textSec == nil || len(textSec.Data) < 16 {
		return nil
	}
	var results []IndirectBranchSite
	for off := 12; off+4 <= len(textSec.Data); off += 4 {
		enc := binary.LittleEndian.Uint32(textSec.Data[off : off+4])
		if (enc & 0xFFFFFC1F) != 0xD61F0000 {
			continue
		}
		brAddr := textSec.Addr + uint64(off)
		brReg := int((enc >> 5) & 0x1F)
		if brReg == 30 {
			continue
		}

		prevEnc := binary.LittleEndian.Uint32(textSec.Data[off-4 : off])
		isAddShifted := (prevEnc&0x7FE0FC00 == 0x0B000000) || (prevEnc&0xFFE0FC00 == 0x8B000000)
		isAddExtended := (prevEnc&0xFFE00000 == 0x8B200000) || (prevEnc&0x7FE00000 == 0x0B200000)
		if !isAddShifted && !isAddExtended {
			continue
		}

		prevPrevEnc := binary.LittleEndian.Uint32(textSec.Data[off-8 : off-4])
		isNeg := (prevPrevEnc&0x7FE0FFE0 == 0x4B0003E0) || (prevPrevEnc&0xFFE0FFE0 == 0xCB0003E0)
		isSub := false
		if !isNeg {
			isSub = (prevPrevEnc&0x7F000000 == 0x4B000000) || (prevPrevEnc&0x7F000000 == 0x6B000000) ||
				(prevPrevEnc&0xFF000000 == 0xCB000000) || (prevPrevEnc&0xFF000000 == 0xEB000000)
		}
		if !isNeg && !isSub {
			continue
		}

		var xorKeyImm uint64
		found := false
		scanStart := off - 40
		if scanStart < 0 {
			scanStart = 0
		}
		type movPart struct {
			isZ  bool
			imm  uint64
			hw   uint32
			reg  uint32
		}
		var parts []movPart
		for s := off - 12; s >= scanStart; s -= 4 {
			sEnc := binary.LittleEndian.Uint32(textSec.Data[s : s+4])
			if sEnc&0x7F800000 == 0x52800000 {
				imm16 := (sEnc >> 5) & 0xFFFF
				hw := (sEnc >> 21) & 3
				rd := sEnc & 0x1F
				parts = append(parts, movPart{isZ: true, imm: uint64(imm16), hw: hw, reg: rd})
			} else if sEnc&0x7F800000 == 0x72800000 {
				imm16 := (sEnc >> 5) & 0xFFFF
				hw := (sEnc >> 21) & 3
				rd := sEnc & 0x1F
				parts = append(parts, movPart{isZ: false, imm: uint64(imm16), hw: hw, reg: rd})
			}
		}
		if len(parts) >= 1 {
			for _, p := range parts {
				if p.isZ {
					xorKeyImm = p.imm << (p.hw * 16)
					found = true
					targetReg := p.reg
					for _, k := range parts {
						if !k.isZ && k.reg == targetReg {
							mask := uint64(0xFFFF) << (k.hw * 16)
							xorKeyImm = (xorKeyImm &^ mask) | (k.imm << (k.hw * 16))
						}
					}
					break
				}
			}
		}
		if !found {
			continue
		}

		var dwordAddr uint64
		for s := off - 16; s >= scanStart; s -= 4 {
			sEnc := binary.LittleEndian.Uint32(textSec.Data[s : s+4])
			isLdrW := (sEnc & 0xFFC00000) == 0xB9400000
			isLdrX := (sEnc & 0xFFC00000) == 0xF9400000
			if isLdrW || isLdrX {
				baseReg := (sEnc >> 5) & 0x1F
				imm12raw := (sEnc >> 10) & 0xFFF
				var imm12 uint32
				if isLdrW {
					imm12 = imm12raw << 2
				} else {
					imm12 = imm12raw << 3
				}
				for p := s - 4; p >= scanStart; p -= 4 {
					pEnc := binary.LittleEndian.Uint32(textSec.Data[p : p+4])
					if pEnc&0x9F000000 == 0x90000000 && (pEnc&0x1F) == baseReg {
						immHi := (pEnc >> 5) & 0x7FFFF
						immLo := (pEnc >> 29) & 0x3
						pageImm := int64((uint64(immHi)<<2 | uint64(immLo)) << 12)
						if pageImm&(1<<32) != 0 {
							pageImm |= ^int64(0x1FFFFFFFF)
						}
						instrAddr := textSec.Addr + uint64(p)
						page := (instrAddr & ^uint64(0xFFF)) + uint64(pageImm)
						dwordAddr = page + uint64(imm12)
						break
					}
				}
				if dwordAddr != 0 {
					break
				}
			}
		}

		if dwordAddr == 0 {
			continue
		}

		encVal := uint64(m.ReadUint32(dwordAddr))
		displacement := encVal ^ (xorKeyImm & 0xFFFFFFFF)
		signedDisp := int32(displacement)
		_ = signedDisp

		results = append(results, IndirectBranchSite{
			BrVA:     brAddr,
			TargetVA: 0,
			Index:    -1,
			Key:      xorKeyImm,
		})
	}
	return results
}

func ResolveIndirectBranches(m *MachOBinary) []IndirectBranchSite {
	directResults := ResolveIndirectBranchesDirectScan(m)

	tableAddr, tableEntries := findIndirectBranchTable(m)
	if tableAddr == 0 || len(tableEntries) == 0 {
		return directResults
	}

	textSec := m.FindSection("__text")
	if textSec == nil || len(textSec.Data) < 4 {
		return nil
	}

	type brSite struct {
		addr   uint64
		regNum int
	}

	var sites []brSite
	for off := 0; off+4 <= len(textSec.Data); off += 4 {
		enc := binary.LittleEndian.Uint32(textSec.Data[off : off+4])
		if (enc & 0xFFFFFC1F) != 0xD61F0000 {
			continue
		}
		rn := int((enc >> 5) & 0x1F)
		if rn == 30 {
			continue
		}
		sites = append(sites, brSite{
			addr:   textSec.Addr + uint64(off),
			regNum: rn,
		})
		if len(sites) >= 500 {
			break
		}
	}

	var results []IndirectBranchSite
	for _, site := range sites {
		res := traceBackwardForBR(m, textSec, site.addr, site.regNum, tableAddr, tableEntries)
		if res != nil {
			results = append(results, *res)
		}
	}

	if len(results) == 0 {
		encResults := resolveEncryptedIndirectBranches(m, tableAddr, tableEntries)
		results = append(results, encResults...)
	}

	dr := ResolveIndirectBranchesDirectScan(m)
	if len(dr) > len(results) {
		results = dr
	}

	return results
}

func traceBackwardForBR(m *MachOBinary, textSec *MachoSection, brAddr uint64, regNum int, tableAddr uint64, tableEntries []uint64) *IndirectBranchSite {
	windowInsns := 24
	windowBytes := uint64(windowInsns * 4)

	startAddr := brAddr
	if startAddr > windowBytes {
		startAddr -= windowBytes
	} else {
		startAddr = textSec.Addr
	}
	if startAddr < textSec.Addr {
		startAddr = textSec.Addr
	}

	var insns []Instruction
	for addr := startAddr; addr < brAddr; addr += 4 {
		secOff := addr - textSec.Addr
		if secOff+4 > uint64(len(textSec.Data)) {
			break
		}
		data := textSec.Data[secOff : secOff+4]
		if ins, ok := DecodeInstruction(data, addr); ok {
			insns = append(insns, ins)
		}
	}

	regs := make(map[int]uint64)
	regTag := make(map[int]int)

	for _, ins := range insns {
		mn := strings.ToUpper(ins.Mnemonic)
		if ins.Op0Type != OpReg || ins.Op0Reg < 0 || ins.Op0Reg > 30 {
			if isTerminator(mn) {
				regs = make(map[int]uint64)
				regTag = make(map[int]int)
			}
			continue
		}
		d := ins.Op0Reg

		switch mn {
		case "ADRP":
			if ins.Op1Type == OpPCRel || ins.Op1Type == OpImm {
				val := uint64(ins.Op1Imm)
				if val == 0 {
					val = ins.Addr & ^uint64(0xFFF)
				}
				regs[d] = val
				regTag[d] = TagAddr
			}
		case "ADR", "ADRL":
			if ins.Op1Type == OpPCRel || ins.Op1Type == OpImm {
				regs[d] = uint64(ins.Op1Imm)
				regTag[d] = TagAddr
			}
		case "ADD", "ADDS":
			if ins.Op1Type == OpReg && ins.Op2Type == OpImm {
				src := ins.Op1Reg
				if tag, ok := regTag[src]; ok && tag == TagAddr {
					regs[d] = regs[src] + uint64(ins.Op2Imm)
					regTag[d] = TagAddr
				} else {
					delete(regs, d)
					delete(regTag, d)
				}
			} else if ins.Op1Type == OpReg && (isRegOrShifted(ins.Op2Type)) && ins.Op2Reg >= 0 && ins.Op2Reg <= 30 {
				s1Tag, s1ok := regTag[ins.Op1Reg]
				s2Tag, s2ok := regTag[ins.Op2Reg]
				if s1ok && s2ok {
					regs[d] = regs[ins.Op1Reg] + regs[ins.Op2Reg]
					if s1Tag == TagAddr {
						regTag[d] = TagAddr
					} else {
						regTag[d] = s2Tag
					}
				} else if s1ok {
					regs[d] = regs[ins.Op1Reg]
					regTag[d] = s1Tag
				} else {
					delete(regs, d)
					delete(regTag, d)
				}
			} else {
				delete(regs, d)
				delete(regTag, d)
			}
		case "NEG":
			if ins.Op1Type == OpReg && ins.Op1Reg >= 0 && ins.Op1Reg <= 30 {
				if tag, ok := regTag[ins.Op1Reg]; ok && tag == TagImm {
					regs[d] = uint64(-int64(regs[ins.Op1Reg]))
					regTag[d] = TagImm
				} else {
					delete(regs, d)
					delete(regTag, d)
				}
			} else {
				delete(regs, d)
				delete(regTag, d)
			}
		case "SUB", "SUBS":
			if ins.Op1Type == OpReg && ins.Op2Type == OpImm {
				src := ins.Op1Reg
				if tag, ok := regTag[src]; ok {
					regs[d] = regs[src] - uint64(ins.Op2Imm)
					regTag[d] = tag
				} else {
					delete(regs, d)
					delete(regTag, d)
				}
			} else {
				delete(regs, d)
				delete(regTag, d)
			}
		case "LDR", "LDUR":
			if ins.Op1Type == OpMem {
				base := ins.Op1Reg
				if tag, ok := regTag[base]; ok && tag == TagAddr {
					loadAddr := uint64(int64(regs[base]) + ins.Op1Imm)
					b := m.ReadBytes(loadAddr, 8)
					if b != nil {
						val := binary.LittleEndian.Uint64(b)
						if val != 0 {
							regs[d] = loadAddr
							regTag[d] = TagIndirect
						} else {
							delete(regs, d)
							delete(regTag, d)
						}
					} else {
						delete(regs, d)
						delete(regTag, d)
					}
				} else {
					delete(regs, d)
					delete(regTag, d)
				}
			} else {
				delete(regs, d)
				delete(regTag, d)
			}
		case "MOV":
			if ins.Op1Type == OpReg && ins.Op1Reg >= 0 && ins.Op1Reg <= 30 {
				src := ins.Op1Reg
				if tag, ok := regTag[src]; ok {
					regs[d] = regs[src]
					regTag[d] = tag
				} else {
					delete(regs, d)
					delete(regTag, d)
				}
			} else if ins.Op1Type == OpImm {
				regs[d] = uint64(ins.Op1Imm)
				regTag[d] = TagImm
			} else {
				delete(regs, d)
				delete(regTag, d)
			}
		case "MOVZ":
			if ins.Op1Type == OpImm {
				imm := uint64(ins.Op1Imm) & 0xFFFF
				shift := uint64(0)
				if ins.Op2Type == OpImm {
					shift = uint64(ins.Op2Imm)
				}
				regs[d] = imm << shift
				regTag[d] = TagImm
			} else {
				delete(regs, d)
				delete(regTag, d)
			}
		case "MOVK":
			if ins.Op1Type == OpImm {
				imm16 := uint64(ins.Op1Imm) & 0xFFFF
				shift := uint64(0)
				if ins.Op2Type == OpImm {
					shift = uint64(ins.Op2Imm)
				}
				base := regs[d]
				mask := uint64(0xFFFF) << shift
				regs[d] = (base &^ mask) | (imm16 << shift)
				regTag[d] = TagImm
			}
		case "EOR", "EON", "BIC", "ORN":
			if ins.Op1Type == OpReg && isRegOrShifted(ins.Op2Type) {
				s1r, s1ok := ins.Op1Reg, regTag[ins.Op1Reg] != 0
				s2r, s2ok := ins.Op2Reg, regTag[ins.Op2Reg] != 0
				if s1ok && s2ok {
					regs[d] = regs[s1r]
					regTag[d] = regTag[s1r]
					_ = s2r
				} else {
					delete(regs, d)
					delete(regTag, d)
				}
			} else if ins.Op1Type == OpReg && ins.Op2Type == OpImm {
				src := ins.Op1Reg
				if _, ok := regTag[src]; ok {
					regs[d] = regs[src]
					regTag[d] = regTag[src]
				} else {
					delete(regs, d)
					delete(regTag, d)
				}
			} else {
				delete(regs, d)
				delete(regTag, d)
			}
		default:
			if isTerminator(mn) {
				regs = make(map[int]uint64)
				regTag = make(map[int]int)
			} else if !isNonDestMnemonic(mn) {
				delete(regs, d)
				delete(regTag, d)
			}
		}
	}

	tag, hasTag := regTag[regNum]
	if !hasTag {
		return nil
	}

	if tag == TagIndirect {
		loadAddr := regs[regNum]
		return tryMatchTable(brAddr, loadAddr, 0, false, tableAddr, tableEntries, m)
	}

	if tag == TagAddr {
		loadAddr := regs[regNum]
		return tryMatchTable(brAddr, loadAddr, 0, false, tableAddr, tableEntries, m)
	}

	if tag == TagImm {
		targetVA := regs[regNum]
		if m.IsInText(targetVA) {
			return &IndirectBranchSite{
				BrVA:     brAddr,
				TargetVA: targetVA,
				Index:    -1,
				Key:      0,
			}
		}
	}

	return nil
}

func tryMatchTable(brAddr, loadAddr, key uint64, hasKey bool, tableAddr uint64, tableEntries []uint64, m *MachOBinary) *IndirectBranchSite {
	if loadAddr < tableAddr {
		return nil
	}
	offset := loadAddr - tableAddr
	if offset%8 != 0 {
		return nil
	}
	idx := int(offset / 8)
	if idx >= len(tableEntries) {
		return nil
	}

	targetVA := tableEntries[idx]
	if hasKey {
		candidates := []uint64{
			targetVA ^ key,
			(targetVA - key) & 0xFFFFFFFFFFFFFFFF,
			(targetVA + key) & 0xFFFFFFFFFFFFFFFF,
		}
		for _, c := range candidates {
			if m.IsInText(c) {
				return &IndirectBranchSite{
					BrVA:     brAddr,
					TargetVA: c,
					Index:    idx,
					Key:      key,
				}
			}
		}
		return nil
	}

	if !m.IsInText(targetVA) {
		return nil
	}
	return &IndirectBranchSite{
		BrVA:     brAddr,
		TargetVA: targetVA,
		Index:    idx,
		Key:      key,
	}
}

func resolveEncryptedIndirectBranches(m *MachOBinary, tableAddr uint64, tableEntries []uint64) []IndirectBranchSite {
	var results []IndirectBranchSite
	textSec := m.FindSection("__text")
	if textSec == nil || len(textSec.Data) < 4 {
		return nil
	}

	for off := 0; off+4 <= len(textSec.Data); off += 4 {
		enc := binary.LittleEndian.Uint32(textSec.Data[off : off+4])
		if (enc & 0xFFFFFC1F) != 0xD61F0000 {
			continue
		}
		brAddr := textSec.Addr + uint64(off)
		brReg := int((enc >> 5) & 0x1F)
		if brReg == 30 {
			continue
		}

		windowInsns := 32
		windowBytes := uint64(windowInsns * 4)
		startAddr := brAddr
		if startAddr > windowBytes {
			startAddr -= windowBytes
		} else {
			startAddr = textSec.Addr
		}

		var insns []Instruction
		for addr := startAddr; addr < brAddr; addr += 4 {
			secOff := addr - textSec.Addr
			if secOff+4 > uint64(len(textSec.Data)) {
				break
			}
			data := textSec.Data[secOff : secOff+4]
			if ins, ok := DecodeInstruction(data, addr); ok {
				insns = append(insns, ins)
			}
		}

		var xorKey uint64
		hasKey := false

		for i := len(insns) - 1; i >= 0 && i >= len(insns)-10; i-- {
			ins := insns[i]
			if ins.Mnemonic == "SUB" && ins.Op0Type == OpReg && ins.Op0Reg == brReg &&
				ins.Op1Type == OpReg && ins.Op1Reg == brReg &&
				ins.Op2Type == OpReg && ins.Op2Reg >= 0 && ins.Op2Reg <= 30 {
				for j := i - 1; j >= 0 && j >= i-10; j-- {
					if insns[j].Op0Type == OpReg && insns[j].Op0Reg == ins.Op2Reg {
						if insns[j].Mnemonic == "EOR" && insns[j].Op2Type == OpImm {
							xorKey = uint64(insns[j].Op2Imm)
							hasKey = true
						}
						break
					}
				}
				if hasKey {
					break
				}
			}
			if (ins.Mnemonic == "ADD" || ins.Mnemonic == "ADDS") && ins.Op0Type == OpReg && ins.Op0Reg == brReg &&
				ins.Op1Type == OpReg && ins.Op1Reg == brReg {
				addSrcReg := -1
				if ins.Op2Type == OpReg && ins.Op2Reg >= 0 && ins.Op2Reg <= 30 {
					addSrcReg = ins.Op2Reg
				} else if ins.Op2Type == OpRegShift && ins.Op2Reg >= 0 && ins.Op2Reg <= 30 {
					addSrcReg = ins.Op2Reg
				}
				if addSrcReg >= 0 {
					for j := i - 1; j >= 0 && j >= i-4; j-- {
						if insns[j].Mnemonic == "NEG" && insns[j].Op0Type == OpReg && insns[j].Op0Reg == addSrcReg {
							negSrc := insns[j].Op1Reg
							for k := j - 1; k >= 0 && k >= j-6; k-- {
								if insns[k].Op0Type == OpReg && insns[k].Op0Reg == negSrc {
									if insns[k].Mnemonic == "EOR" {
										if insns[k].Op2Type == OpImm {
											xorKey = uint64(insns[k].Op2Imm)
											hasKey = true
										} else if insns[k].Op2Type == OpReg && insns[k].Op2Reg >= 0 && insns[k].Op2Reg <= 30 {
											for kk := k - 1; kk >= 0 && kk >= k-4; kk-- {
												if insns[kk].Op0Type == OpReg && insns[kk].Op0Reg == insns[k].Op2Reg {
													if insns[kk].Mnemonic == "MOV" && insns[kk].Op1Type == OpImm {
														xorKey = uint64(insns[kk].Op1Imm)
														hasKey = true
													}
													break
												}
											}
										}
										break
									}
									break
								}
							}
							break
						}
					}
				}
				if hasKey {
					break
				}
			}
		}

		if hasKey && xorKey != 0 {
			for idx, entry := range tableEntries {
				target := (entry - xorKey) & 0xFFFFFFFFFFFFFFFF
				if m.IsInText(target) {
					results = append(results, IndirectBranchSite{
						BrVA:     brAddr,
						TargetVA: target,
						Index:    idx,
						Key:      xorKey,
					})
					break
				}
				negKey := uint64(-int64(xorKey)) & 0xFFFFFFFF
				target2 := (entry + negKey) & 0xFFFFFFFFFFFFFFFF
				if m.IsInText(target2) {
					results = append(results, IndirectBranchSite{
						BrVA:     brAddr,
						TargetVA: target2,
						Index:    idx,
						Key:      xorKey,
					})
					break
				}
				target3 := entry ^ xorKey
				if m.IsInText(target3) {
					results = append(results, IndirectBranchSite{
						BrVA:     brAddr,
						TargetVA: target3,
						Index:    idx,
						Key:      xorKey,
					})
					break
				}
			}
		}
	}
	return results
}

func findIndirectBranchTable(m *MachOBinary) (uint64, []uint64) {
	symNames := []string{
		"IndirectBranchingGlobalTable",
		"_IndirectBranchingGlobalTable",
		"indbrgvtable",
	}
	for _, name := range symNames {
		if addr, ok := m.FindSymbol(name); ok && addr != 0 {
			entries := decodeTableEntries(m, addr)
			if len(entries) > 0 {
				return addr, entries
			}
		}
	}

	return heuristicFindTable(m)
}

func decodeTableEntries(m *MachOBinary, tableAddr uint64) []uint64 {
	var entries []uint64
	addr := tableAddr
	for {
		val := m.ReadUint64(addr)
		if val == 0 || val == 0xFFFFFFFFFFFFFFFF {
			break
		}
		if !m.IsInText(val) {
			break
		}
		entries = append(entries, val)
		addr += 8
		if len(entries) > 1000000 {
			break
		}
	}
	return entries
}

func heuristicFindTable(m *MachOBinary) (uint64, []uint64) {
	scanSections := []string{"__const", "__data", "__data_const"}

	var bestAddr uint64
	var bestCount int

	for _, secName := range scanSections {
		sec := m.FindSection(secName)
		if sec == nil || len(sec.Data) < 8 {
			continue
		}

		runStart := uint64(0)
		runCount := 0

		for off := 0; off+8 <= len(sec.Data); off += 8 {
			val := binary.LittleEndian.Uint64(sec.Data[off : off+8])
			if val != 0 && val != 0xFFFFFFFFFFFFFFFF && m.IsInText(val) {
				if runCount == 0 {
					runStart = sec.Addr + uint64(off)
				}
				runCount++
			} else {
				if runCount > bestCount && runCount >= 8 {
					bestAddr = runStart
					bestCount = runCount
				}
				runCount = 0
			}
		}
		if runCount > bestCount && runCount >= 8 {
			bestAddr = runStart
			bestCount = runCount
		}
	}

	if bestAddr == 0 {
		return 0, nil
	}

	entries := decodeTableEntries(m, bestAddr)
	return bestAddr, entries
}
