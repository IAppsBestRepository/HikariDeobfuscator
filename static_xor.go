package main

import (
	"encoding/binary"
	"sort"
)

type xorHit struct {
	srcAddr uint64
	dstAddr uint64
	plain   byte
}

func applyShift64(val uint64, shiftImm int64) uint64 {
	shiftType := int(shiftImm >> 8)
	amount := uint(shiftImm & 0xFF)
	switch shiftType {
	case ShiftLSL:
		return val << amount
	case ShiftLSR:
		return val >> amount
	case ShiftASR:
		return uint64(int64(val) >> amount)
	case ShiftROR:
		return (val >> amount) | (val << (64 - amount))
	}
	return val
}

func isRegOrShifted(opType int) bool {
	return opType == OpReg || opType == OpRegShift
}

func identityTable() *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = byte(i)
	}
	return t
}

func constTablePtr(v byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = v
	}
	return t
}

func cloneTable(src *[256]byte) *[256]byte {
	t := new([256]byte)
	*t = *src
	return t
}

func composeXorImm(src *[256]byte, k byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = src[i] ^ k
	}
	return t
}

func composeAndImm(src *[256]byte, k byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = src[i] & k
	}
	return t
}

func composeOrrImm(src *[256]byte, k byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = src[i] | k
	}
	return t
}

func composeBicImm(src *[256]byte, k byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = src[i] & ^k
	}
	return t
}

func composeMvn(src *[256]byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = ^src[i]
	}
	return t
}

func composeAddImm(src *[256]byte, k byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = src[i] + k
	}
	return t
}

func composeSubImm(src *[256]byte, k byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = src[i] - k
	}
	return t
}

func composeNeg(src *[256]byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = byte(-int8(src[i]))
	}
	return t
}

func composeMulImm(src *[256]byte, k byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = src[i] * k
	}
	return t
}

func composeLslImm(src *[256]byte, shift uint64) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = byte(src[i] << shift)
	}
	return t
}

func composeLsrImm(src *[256]byte, shift uint64) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = byte(src[i] >> shift)
	}
	return t
}

func composeEonImm(src *[256]byte, k byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = src[i] ^ ^k
	}
	return t
}

func composeOrnImm(src *[256]byte, k byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = src[i] | ^k
	}
	return t
}

func composeUbfx(src *[256]byte, lsb, width uint64) *[256]byte {
	mask := byte((1 << width) - 1)
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = (src[i] >> lsb) & mask
	}
	return t
}

func composeRsubImm(src *[256]byte, k byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = k - src[i]
	}
	return t
}

func composeXorTab(a, b *[256]byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = a[i] ^ b[i]
	}
	return t
}

func composeAndTab(a, b *[256]byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = a[i] & b[i]
	}
	return t
}

func composeOrrTab(a, b *[256]byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = a[i] | b[i]
	}
	return t
}

func composeBicTab(a, b *[256]byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = a[i] & ^b[i]
	}
	return t
}

func composeEonTab(a, b *[256]byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = a[i] ^ ^b[i]
	}
	return t
}

func composeOrnTab(a, b *[256]byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = a[i] | ^b[i]
	}
	return t
}

func composeAddTab(a, b *[256]byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = a[i] + b[i]
	}
	return t
}

func composeSubTab(a, b *[256]byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = a[i] - b[i]
	}
	return t
}

func composeMulTab(a, b *[256]byte) *[256]byte {
	t := new([256]byte)
	for i := 0; i < 256; i++ {
		t[i] = a[i] * b[i]
	}
	return t
}

func tableIsConst(t *[256]byte) (byte, bool) {
	v := t[0]
	for i := 1; i < 256; i++ {
		if t[i] != v {
			return 0, false
		}
	}
	return v, true
}

func StaticXORDecrypt(m *MachOBinary) ([]DecryptedString, map[uint64]byte) {
	textSec := m.FindSection("__text")
	if textSec == nil || len(textSec.Data) < 16 {
		return nil, nil
	}

	insns := WalkInstructions(m, textSec.Addr, textSec.Addr+textSec.Size)
	if len(insns) == 0 {
		return nil, nil
	}

	hits := collectXORHits(m, insns)
	if len(hits) == 0 {
		return nil, nil
	}

	plainMap := make(map[uint64]byte, len(hits))
	for _, h := range hits {
		if existing, ok := plainMap[h.dstAddr]; ok {
			if AsciiScore(h.plain) < AsciiScore(existing) {
				plainMap[h.dstAddr] = h.plain
			}
		} else {
			plainMap[h.dstAddr] = h.plain
		}
	}

	strings := groupIntoStrings(plainMap, m)
	return strings, plainMap
}

func collectXORHits(m *MachOBinary, insns []Instruction) []xorHit {
	const (
		rNone  = 0
		rAddr  = 1
		rImm   = 2
		rTable = 3
	)

	type regInfo struct {
		tag   int
		val   uint64
		table *[256]byte
	}

	runPass := func(regs []regInfo, ldrbSource []uint64) []xorHit {
		var results []xorHit

		resetVolatile := func() {
			for i := 0; i <= 18; i++ {
				regs[i] = regInfo{}
				ldrbSource[i] = 0
			}
		}

		resolveTable := func(r regInfo) (byte, bool) {
			if r.tag == rImm {
				return byte(r.val), true
			}
			if r.tag == rTable && r.table != nil {
				if v, ok := tableIsConst(r.table); ok {
					return v, true
				}
			}
			return 0, false
		}

		for _, insn := range insns {
			mn := insn.Mnemonic
			d := insn.Op0Reg

			if isTerminator(mn) && mn != "BL" && mn != "BLR" {
				if mn == "RET" {
					for i := range regs {
						regs[i] = regInfo{}
						ldrbSource[i] = 0
					}
				} else {
					for i := range regs {
						if regs[i].tag != rAddr && regs[i].tag != rImm && regs[i].tag != rTable {
							regs[i] = regInfo{}
						}
						ldrbSource[i] = 0
					}
				}
				continue
			}

			if mn == "BL" || mn == "BLR" {
				resetVolatile()
				continue
			}

			if insn.Op0Type != OpReg || d < 0 || d > 30 {
				continue
			}

			switch mn {
			case "ADRP":
				regs[d] = regInfo{tag: rAddr, val: uint64(insn.Op1Imm)}
				ldrbSource[d] = 0

			case "ADR", "ADRL":
				val := uint64(insn.Op1Imm)
				if val != 0 {
					regs[d] = regInfo{tag: rAddr, val: val}
				} else {
					regs[d] = regInfo{}
				}
				ldrbSource[d] = 0

			case "ADD", "ADDS":
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 && insn.Op2Type == OpImm {
					src := regs[insn.Op1Reg]
					if src.tag == rAddr {
						regs[d] = regInfo{tag: rAddr, val: src.val + uint64(insn.Op2Imm)}
						ldrbSource[d] = 0
						continue
					}
					if src.tag == rTable && src.table != nil && ldrbSource[insn.Op1Reg] != 0 {
						regs[d] = regInfo{tag: rTable, table: composeAddImm(src.table, byte(insn.Op2Imm))}
						ldrbSource[d] = ldrbSource[insn.Op1Reg]
						continue
					}
					if src.tag == rImm {
						regs[d] = regInfo{tag: rImm, val: src.val + uint64(insn.Op2Imm)}
						ldrbSource[d] = 0
						continue
					}
				}
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 &&
					isRegOrShifted(insn.Op2Type) && insn.Op2Reg >= 0 && insn.Op2Reg <= 30 {
					s1 := regs[insn.Op1Reg]
					s2 := regs[insn.Op2Reg]
					s2val := s2.val
					if insn.Op2Type == OpRegShift && (s2.tag == rImm) {
						s2val = applyShift64(s2val, insn.Op2Imm)
					}
					if s1.tag == rTable && s1.table != nil && ldrbSource[insn.Op1Reg] != 0 {
						if s2.tag == rImm {
							regs[d] = regInfo{tag: rTable, table: composeAddImm(s1.table, byte(s2val))}
							ldrbSource[d] = ldrbSource[insn.Op1Reg]
							continue
						}
						if s2.tag == rTable && s2.table != nil {
							if k2, ok := tableIsConst(s2.table); ok {
								regs[d] = regInfo{tag: rTable, table: composeAddImm(s1.table, k2)}
								ldrbSource[d] = ldrbSource[insn.Op1Reg]
								continue
							}
							if ldrbSource[insn.Op1Reg] == ldrbSource[insn.Op2Reg] {
								regs[d] = regInfo{tag: rTable, table: composeAddTab(s1.table, s2.table)}
								ldrbSource[d] = ldrbSource[insn.Op1Reg]
								continue
							}
						}
					}
					if s2.tag == rTable && s2.table != nil && ldrbSource[insn.Op2Reg] != 0 {
						if s1.tag == rImm {
							regs[d] = regInfo{tag: rTable, table: composeAddImm(s2.table, byte(s1.val))}
							ldrbSource[d] = ldrbSource[insn.Op2Reg]
							continue
						}
						if s1.tag == rTable && s1.table != nil {
							if k1, ok := tableIsConst(s1.table); ok {
								regs[d] = regInfo{tag: rTable, table: composeAddImm(s2.table, k1)}
								ldrbSource[d] = ldrbSource[insn.Op2Reg]
								continue
							}
						}
					}
					if s1.tag == rImm && s2.tag == rImm {
						regs[d] = regInfo{tag: rImm, val: s1.val + s2val}
						ldrbSource[d] = 0
						continue
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "SUB", "SUBS":
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 && insn.Op2Type == OpImm {
					src := regs[insn.Op1Reg]
					if src.tag == rAddr {
						regs[d] = regInfo{tag: rAddr, val: src.val - uint64(insn.Op2Imm)}
						ldrbSource[d] = 0
						continue
					}
					if src.tag == rTable && src.table != nil && ldrbSource[insn.Op1Reg] != 0 {
						regs[d] = regInfo{tag: rTable, table: composeSubImm(src.table, byte(insn.Op2Imm))}
						ldrbSource[d] = ldrbSource[insn.Op1Reg]
						continue
					}
					if src.tag == rImm {
						regs[d] = regInfo{tag: rImm, val: src.val - uint64(insn.Op2Imm)}
						ldrbSource[d] = 0
						continue
					}
				}
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 &&
					isRegOrShifted(insn.Op2Type) && insn.Op2Reg >= 0 && insn.Op2Reg <= 30 {
					s1 := regs[insn.Op1Reg]
					s2 := regs[insn.Op2Reg]
					s2val := s2.val
					if insn.Op2Type == OpRegShift && (s2.tag == rImm) {
						s2val = applyShift64(s2val, insn.Op2Imm)
					}
					if s1.tag == rTable && s1.table != nil && ldrbSource[insn.Op1Reg] != 0 {
						if s2.tag == rImm {
							regs[d] = regInfo{tag: rTable, table: composeSubImm(s1.table, byte(s2val))}
							ldrbSource[d] = ldrbSource[insn.Op1Reg]
							continue
						}
						if s2.tag == rTable && s2.table != nil {
							if k2, ok := tableIsConst(s2.table); ok {
								regs[d] = regInfo{tag: rTable, table: composeSubImm(s1.table, k2)}
								ldrbSource[d] = ldrbSource[insn.Op1Reg]
								continue
							}
							if ldrbSource[insn.Op1Reg] == ldrbSource[insn.Op2Reg] {
								regs[d] = regInfo{tag: rTable, table: composeSubTab(s1.table, s2.table)}
								ldrbSource[d] = ldrbSource[insn.Op1Reg]
								continue
							}
						}
					}
					if s2.tag == rTable && s2.table != nil && ldrbSource[insn.Op2Reg] != 0 {
						if s1.tag == rImm {
							regs[d] = regInfo{tag: rTable, table: composeRsubImm(s2.table, byte(s1.val))}
							ldrbSource[d] = ldrbSource[insn.Op2Reg]
							continue
						}
					}
					if s1.tag == rImm && s2.tag == rImm {
						regs[d] = regInfo{tag: rImm, val: s1.val - s2val}
						ldrbSource[d] = 0
						continue
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "MUL":
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 &&
					insn.Op2Type == OpReg && insn.Op2Reg >= 0 && insn.Op2Reg <= 30 {
					s1 := regs[insn.Op1Reg]
					s2 := regs[insn.Op2Reg]
					if s1.tag == rTable && s1.table != nil && ldrbSource[insn.Op1Reg] != 0 {
						if s2.tag == rImm {
							regs[d] = regInfo{tag: rTable, table: composeMulImm(s1.table, byte(s2.val))}
							ldrbSource[d] = ldrbSource[insn.Op1Reg]
							continue
						}
						if s2.tag == rTable && s2.table != nil {
							if k2, ok := tableIsConst(s2.table); ok {
								regs[d] = regInfo{tag: rTable, table: composeMulImm(s1.table, k2)}
								ldrbSource[d] = ldrbSource[insn.Op1Reg]
								continue
							}
							if ldrbSource[insn.Op1Reg] == ldrbSource[insn.Op2Reg] {
								regs[d] = regInfo{tag: rTable, table: composeMulTab(s1.table, s2.table)}
								ldrbSource[d] = ldrbSource[insn.Op1Reg]
								continue
							}
						}
					}
					if s2.tag == rTable && s2.table != nil && ldrbSource[insn.Op2Reg] != 0 {
						if s1.tag == rImm {
							regs[d] = regInfo{tag: rTable, table: composeMulImm(s2.table, byte(s1.val))}
							ldrbSource[d] = ldrbSource[insn.Op2Reg]
							continue
						}
						if s1.tag == rTable && s1.table != nil {
							if k1, ok := tableIsConst(s1.table); ok {
								regs[d] = regInfo{tag: rTable, table: composeMulImm(s2.table, k1)}
								ldrbSource[d] = ldrbSource[insn.Op2Reg]
								continue
							}
						}
					}
					if s1.tag == rImm && s2.tag == rImm {
						regs[d] = regInfo{tag: rImm, val: uint64(byte(s1.val) * byte(s2.val))}
						ldrbSource[d] = 0
						continue
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "MADD":
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 &&
					insn.Op2Type == OpReg && insn.Op2Reg >= 0 && insn.Op2Reg <= 30 &&
					insn.Op3Type == OpReg && insn.Op3Reg >= 0 && insn.Op3Reg <= 30 {
					s1 := regs[insn.Op1Reg]
					s2 := regs[insn.Op2Reg]
					sa := regs[insn.Op3Reg]

					s1known := s1.tag == rImm || (s1.tag == rTable && s1.table != nil)
					s2known := s2.tag == rImm || (s2.tag == rTable && s2.table != nil)
					saknown := sa.tag == rImm || (sa.tag == rTable && sa.table != nil)

					if s1known && s2known && saknown {
						hasTbl := false
						var tblSrc uint64
						var tblReg int

						if s1.tag == rTable && ldrbSource[insn.Op1Reg] != 0 {
							hasTbl = true
							tblSrc = ldrbSource[insn.Op1Reg]
							tblReg = insn.Op1Reg
						} else if s2.tag == rTable && ldrbSource[insn.Op2Reg] != 0 {
							hasTbl = true
							tblSrc = ldrbSource[insn.Op2Reg]
							tblReg = insn.Op2Reg
						} else if sa.tag == rTable && ldrbSource[insn.Op3Reg] != 0 {
							hasTbl = true
							tblSrc = ldrbSource[insn.Op3Reg]
							tblReg = insn.Op3Reg
						}

						if hasTbl {
							s1v, s1const := resolveTable(s1)
							s2v, s2const := resolveTable(s2)
							sav, saconst := resolveTable(sa)

							if s1const && s2const && saconst {
								v := byte(s1v*s2v + sav)
								ct := constTablePtr(v)
								regs[d] = regInfo{tag: rTable, table: ct}
								ldrbSource[d] = tblSrc
								continue
							}

							_ = tblReg
							mulT := new([256]byte)
							for i := 0; i < 256; i++ {
								var v1, v2, va byte
								if s1.tag == rTable && s1.table != nil {
									v1 = s1.table[i]
								} else {
									v1 = byte(s1.val)
								}
								if s2.tag == rTable && s2.table != nil {
									v2 = s2.table[i]
								} else {
									v2 = byte(s2.val)
								}
								if sa.tag == rTable && sa.table != nil {
									va = sa.table[i]
								} else {
									va = byte(sa.val)
								}
								mulT[i] = v1*v2 + va
							}
							regs[d] = regInfo{tag: rTable, table: mulT}
							ldrbSource[d] = tblSrc
							continue
						}

						s1v, _ := resolveTable(s1)
						s2v, _ := resolveTable(s2)
						sav, _ := resolveTable(sa)
						v := byte(s1v*s2v + sav)
						regs[d] = regInfo{tag: rImm, val: uint64(v)}
						ldrbSource[d] = 0
						continue
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "NEG":
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
					s := regs[insn.Op1Reg]
					if s.tag == rTable && s.table != nil && ldrbSource[insn.Op1Reg] != 0 {
						regs[d] = regInfo{tag: rTable, table: composeNeg(s.table)}
						ldrbSource[d] = ldrbSource[insn.Op1Reg]
						continue
					}
					if s.tag == rImm {
						regs[d] = regInfo{tag: rImm, val: uint64(byte(-int8(byte(s.val))))}
						ldrbSource[d] = 0
						continue
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "LSL":
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 && insn.Op2Type == OpImm {
					s := regs[insn.Op1Reg]
					shift := uint64(insn.Op2Imm) & 31
					if s.tag == rTable && s.table != nil && ldrbSource[insn.Op1Reg] != 0 {
						regs[d] = regInfo{tag: rTable, table: composeLslImm(s.table, shift)}
						ldrbSource[d] = ldrbSource[insn.Op1Reg]
						continue
					}
					if s.tag == rImm {
						regs[d] = regInfo{tag: rImm, val: (s.val << shift) & 0xFFFFFFFF}
						ldrbSource[d] = 0
						continue
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "LSR":
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 && insn.Op2Type == OpImm {
					s := regs[insn.Op1Reg]
					shift := uint64(insn.Op2Imm) & 31
					if s.tag == rTable && s.table != nil && ldrbSource[insn.Op1Reg] != 0 {
						regs[d] = regInfo{tag: rTable, table: composeLsrImm(s.table, shift)}
						ldrbSource[d] = ldrbSource[insn.Op1Reg]
						continue
					}
					if s.tag == rImm {
						regs[d] = regInfo{tag: rImm, val: (s.val & 0xFFFFFFFF) >> shift}
						ldrbSource[d] = 0
						continue
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "UBFX":
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 &&
					insn.Op2Type == OpImm && insn.Op3Type == OpImm {
					s := regs[insn.Op1Reg]
					lsb := uint64(insn.Op2Imm) & 31
					width := uint64(insn.Op3Imm)
					if width >= 1 && width <= 32 {
						if s.tag == rTable && s.table != nil && ldrbSource[insn.Op1Reg] != 0 {
							regs[d] = regInfo{tag: rTable, table: composeUbfx(s.table, lsb, width)}
							ldrbSource[d] = ldrbSource[insn.Op1Reg]
							continue
						}
						if s.tag == rImm {
							mask := uint64((1 << width) - 1)
							regs[d] = regInfo{tag: rImm, val: (s.val >> lsb) & mask}
							ldrbSource[d] = 0
							continue
						}
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "SXTB":
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
					s := regs[insn.Op1Reg]
					if s.tag == rTable && s.table != nil && ldrbSource[insn.Op1Reg] != 0 {
						t := new([256]byte)
						for i := 0; i < 256; i++ {
							t[i] = byte(int8(s.table[i]))
						}
						regs[d] = regInfo{tag: rTable, table: t}
						ldrbSource[d] = ldrbSource[insn.Op1Reg]
						continue
					}
					if s.tag == rImm {
						regs[d] = regInfo{tag: rImm, val: uint64(int64(int8(byte(s.val))))}
						ldrbSource[d] = 0
						continue
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "SXTH":
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
					s := regs[insn.Op1Reg]
					if s.tag == rTable && s.table != nil && ldrbSource[insn.Op1Reg] != 0 {
						regs[d] = regInfo{tag: rTable, table: cloneTable(s.table)}
						ldrbSource[d] = ldrbSource[insn.Op1Reg]
						continue
					}
					if s.tag == rImm {
						regs[d] = regInfo{tag: rImm, val: uint64(int64(int16(uint16(s.val))))}
						ldrbSource[d] = 0
						continue
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "UXTB":
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
					s := regs[insn.Op1Reg]
					if s.tag == rTable && s.table != nil && ldrbSource[insn.Op1Reg] != 0 {
						regs[d] = regInfo{tag: rTable, table: cloneTable(s.table)}
						ldrbSource[d] = ldrbSource[insn.Op1Reg]
						continue
					}
					if s.tag == rImm {
						regs[d] = regInfo{tag: rImm, val: s.val & 0xFF}
						ldrbSource[d] = 0
						continue
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "UXTH":
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
					s := regs[insn.Op1Reg]
					if s.tag == rTable && s.table != nil && ldrbSource[insn.Op1Reg] != 0 {
						regs[d] = regInfo{tag: rTable, table: cloneTable(s.table)}
						ldrbSource[d] = ldrbSource[insn.Op1Reg]
						continue
					}
					if s.tag == rImm {
						regs[d] = regInfo{tag: rImm, val: s.val & 0xFFFF}
						ldrbSource[d] = 0
						continue
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "UBFIZ", "SBFIZ":
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 &&
					insn.Op2Type == OpImm && insn.Op3Type == OpImm {
					s := regs[insn.Op1Reg]
					lsb := uint64(insn.Op2Imm) & 63
					width := uint64(insn.Op3Imm)
					if width >= 1 && width <= 32 {
						mask := uint64((1 << width) - 1)
						if s.tag == rTable && s.table != nil && ldrbSource[insn.Op1Reg] != 0 {
							t := new([256]byte)
							for i := 0; i < 256; i++ {
								t[i] = byte((uint64(s.table[i]) & mask) << lsb)
							}
							regs[d] = regInfo{tag: rTable, table: t}
							ldrbSource[d] = ldrbSource[insn.Op1Reg]
							continue
						}
						if s.tag == rImm {
							regs[d] = regInfo{tag: rImm, val: (s.val & mask) << lsb}
							ldrbSource[d] = 0
							continue
						}
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "EXTR":
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 &&
					isRegOrShifted(insn.Op2Type) && insn.Op2Reg >= 0 && insn.Op2Reg <= 30 &&
					insn.Op3Type == OpImm {
					lsb := uint(insn.Op3Imm) & 63
					s1 := regs[insn.Op1Reg]
					s2 := regs[insn.Op2Reg]
					if s1.tag == rImm && s2.tag == rImm {
						combined := (s1.val << 32) | (s2.val & 0xFFFFFFFF)
						regs[d] = regInfo{tag: rImm, val: (combined >> lsb) & 0xFFFFFFFF}
						ldrbSource[d] = 0
						continue
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "CSEL":
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 &&
					insn.Op2Type == OpReg && insn.Op2Reg >= 0 && insn.Op2Reg <= 30 {
					s1 := regs[insn.Op1Reg]
					s2 := regs[insn.Op2Reg]
					s1src := ldrbSource[insn.Op1Reg]
					s2src := ldrbSource[insn.Op2Reg]

					if s1.tag == rTable && s1.table != nil && s1src != 0 &&
						s2.tag == rTable && s2.table != nil && s2src != 0 &&
						s1src == s2src && *s1.table == *s2.table {
						regs[d] = regInfo{tag: rTable, table: cloneTable(s1.table)}
						ldrbSource[d] = s1src
						continue
					}
					if s1.tag == rTable && s1.table != nil && s1src != 0 && s2.tag == rImm {
						if v, ok := tableIsConst(s1.table); ok && v == byte(s2.val) {
							regs[d] = regInfo{tag: rTable, table: cloneTable(s1.table)}
							ldrbSource[d] = s1src
							continue
						}
					}
					if s2.tag == rTable && s2.table != nil && s2src != 0 && s1.tag == rImm {
						if v, ok := tableIsConst(s2.table); ok && v == byte(s1.val) {
							regs[d] = regInfo{tag: rTable, table: cloneTable(s2.table)}
							ldrbSource[d] = s2src
							continue
						}
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "MOV":
				if insn.Op1Type == OpImm {
					regs[d] = regInfo{tag: rImm, val: uint64(insn.Op1Imm)}
					ldrbSource[d] = 0
				} else if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
					sr := regs[insn.Op1Reg]
					if sr.tag == rTable && sr.table != nil {
						regs[d] = regInfo{tag: rTable, table: cloneTable(sr.table)}
					} else {
						regs[d] = sr
					}
					ldrbSource[d] = ldrbSource[insn.Op1Reg]
				} else {
					regs[d] = regInfo{}
					ldrbSource[d] = 0
				}

			case "MOVZ":
				if insn.Op1Type == OpImm {
					imm := uint64(insn.Op1Imm) & 0xFFFF
					shift := uint64(0)
					if insn.Op2Type == OpImm {
						shift = uint64(insn.Op2Imm)
					}
					regs[d] = regInfo{tag: rImm, val: imm << shift}
				} else {
					regs[d] = regInfo{}
				}
				ldrbSource[d] = 0

			case "MOVN":
				if insn.Op1Type == OpImm {
					imm := uint64(insn.Op1Imm) & 0xFFFF
					shift := uint64(0)
					if insn.Op2Type == OpImm {
						shift = uint64(insn.Op2Imm)
					}
					regs[d] = regInfo{tag: rImm, val: ^(imm << shift)}
				} else {
					regs[d] = regInfo{}
				}
				ldrbSource[d] = 0

			case "MOVK":
				if insn.Op1Type == OpImm {
					imm16 := uint64(insn.Op1Imm) & 0xFFFF
					shift := uint64(0)
					if insn.Op2Type == OpImm {
						shift = uint64(insn.Op2Imm)
					}
					cur := regs[d]
					if cur.tag == rImm {
						mask := uint64(0xFFFF) << shift
						regs[d] = regInfo{tag: rImm, val: (cur.val &^ mask) | (imm16 << shift)}
					} else {
						regs[d] = regInfo{tag: rImm, val: imm16 << shift}
					}
				}
				ldrbSource[d] = 0

			case "LDRB", "LDURB", "LDRSB":
				if insn.Op1Type == OpMem || insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
					baseReg := insn.Op1Reg
					if baseReg >= 0 && baseReg <= 30 {
						base := regs[baseReg]
						if base.tag == rAddr {
							var addr uint64
							if insn.Op1Type == OpMemPost {
								addr = base.val
							} else {
								addr = uint64(int64(base.val) + insn.Op1Imm)
							}
							if insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
								regs[baseReg] = regInfo{tag: rAddr, val: uint64(int64(base.val) + insn.Op1Imm)}
								ldrbSource[baseReg] = 0
							}
							if m.IsDataSection(addr) {
								regs[d] = regInfo{tag: rTable, table: identityTable()}
								ldrbSource[d] = addr
								continue
							}
						}
					}
				} else if insn.Op1Type == OpMemReg {
					baseReg := insn.Op1Reg
					idxReg := int(insn.Op1Imm)
					if baseReg >= 0 && baseReg <= 30 && idxReg >= 0 && idxReg <= 30 {
						base := regs[baseReg]
						idx := regs[idxReg]
						if base.tag == rAddr && (idx.tag == rImm || idx.tag == rAddr) {
							addr := base.val + idx.val
							if m.IsDataSection(addr) {
								regs[d] = regInfo{tag: rTable, table: identityTable()}
								ldrbSource[d] = addr
								continue
							}
						}
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "LDR", "LDUR":
				if insn.Op1Type == OpMem || insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
					baseReg := insn.Op1Reg
					if baseReg >= 0 && baseReg <= 30 {
						base := regs[baseReg]
						if base.tag == rAddr {
							var addr uint64
							if insn.Op1Type == OpMemPost {
								addr = base.val
							} else {
								addr = uint64(int64(base.val) + insn.Op1Imm)
							}
							if insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
								regs[baseReg] = regInfo{tag: rAddr, val: uint64(int64(base.val) + insn.Op1Imm)}
								ldrbSource[baseReg] = 0
							}
							if m.IsDataSection(addr) {
								raw := binary.LittleEndian.Uint32(insn.RawBytes[:])
								isX := (raw>>30)&1 == 1
								if !isX {
									regs[d] = regInfo{tag: rTable, table: identityTable()}
									ldrbSource[d] = addr
									continue
								}
								if isX {
									b := m.ReadBytes(addr, 8)
									if b != nil {
										regs[d] = regInfo{tag: rImm, val: binary.LittleEndian.Uint64(b)}
										ldrbSource[d] = 0
										continue
									}
								} else {
									b := m.ReadBytes(addr, 4)
									if b != nil {
										regs[d] = regInfo{tag: rImm, val: uint64(binary.LittleEndian.Uint32(b))}
										ldrbSource[d] = 0
										continue
									}
								}
							}
						}
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "LDRH", "LDURH":
				if insn.Op1Type == OpMem || insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
					baseReg := insn.Op1Reg
					if baseReg >= 0 && baseReg <= 30 {
						base := regs[baseReg]
						if base.tag == rAddr {
							var addr uint64
							if insn.Op1Type == OpMemPost {
								addr = base.val
							} else {
								addr = uint64(int64(base.val) + insn.Op1Imm)
							}
							if insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
								regs[baseReg] = regInfo{tag: rAddr, val: uint64(int64(base.val) + insn.Op1Imm)}
								ldrbSource[baseReg] = 0
							}
							if m.IsDataSection(addr) {
								b := m.ReadBytes(addr, 2)
								if b != nil {
									regs[d] = regInfo{tag: rImm, val: uint64(binary.LittleEndian.Uint16(b))}
									ldrbSource[d] = 0
									continue
								}
							}
						}
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "LDRSH", "LDURSH":
				if insn.Op1Type == OpMem || insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
					baseReg := insn.Op1Reg
					if baseReg >= 0 && baseReg <= 30 {
						base := regs[baseReg]
						if base.tag == rAddr {
							var addr uint64
							if insn.Op1Type == OpMemPost {
								addr = base.val
							} else {
								addr = uint64(int64(base.val) + insn.Op1Imm)
							}
							if insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
								regs[baseReg] = regInfo{tag: rAddr, val: uint64(int64(base.val) + insn.Op1Imm)}
								ldrbSource[baseReg] = 0
							}
							if m.IsDataSection(addr) {
								b := m.ReadBytes(addr, 2)
								if b != nil {
									regs[d] = regInfo{tag: rImm, val: uint64(int64(int16(binary.LittleEndian.Uint16(b))))}
									ldrbSource[d] = 0
									continue
								}
							}
						}
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "LDRSW", "LDURSW":
				if insn.Op1Type == OpMem || insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
					baseReg := insn.Op1Reg
					if baseReg >= 0 && baseReg <= 30 {
						base := regs[baseReg]
						if base.tag == rAddr {
							var addr uint64
							if insn.Op1Type == OpMemPost {
								addr = base.val
							} else {
								addr = uint64(int64(base.val) + insn.Op1Imm)
							}
							if insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
								regs[baseReg] = regInfo{tag: rAddr, val: uint64(int64(base.val) + insn.Op1Imm)}
								ldrbSource[baseReg] = 0
							}
							if m.IsDataSection(addr) {
								b := m.ReadBytes(addr, 4)
								if b != nil {
									regs[d] = regInfo{tag: rImm, val: uint64(int64(int32(binary.LittleEndian.Uint32(b))))}
									ldrbSource[d] = 0
									continue
								}
							}
						}
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "EOR":
				s1Reg := -1
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
					s1Reg = insn.Op1Reg
				}

				if s1Reg >= 0 && insn.Op2Type == OpImm {
					s1 := regs[s1Reg]
					key := byte(insn.Op2Imm & 0xFF)
					if s1.tag == rTable && s1.table != nil && ldrbSource[s1Reg] != 0 {
						regs[d] = regInfo{tag: rTable, table: composeXorImm(s1.table, key)}
						ldrbSource[d] = ldrbSource[s1Reg]
						continue
					}
					if s1.tag == rImm {
						regs[d] = regInfo{tag: rImm, val: s1.val ^ uint64(insn.Op2Imm)}
						ldrbSource[d] = 0
						continue
					}
				}

				if s1Reg >= 0 && isRegOrShifted(insn.Op2Type) && insn.Op2Reg >= 0 && insn.Op2Reg <= 30 {
					s1 := regs[s1Reg]
					s2 := regs[insn.Op2Reg]
					s2val := s2.val
					if insn.Op2Type == OpRegShift && (s2.tag == rImm) {
						s2val = applyShift64(s2val, insn.Op2Imm)
					}

					if s1.tag == rTable && s1.table != nil && ldrbSource[s1Reg] != 0 {
						if s2.tag == rImm {
							regs[d] = regInfo{tag: rTable, table: composeXorImm(s1.table, byte(s2val))}
							ldrbSource[d] = ldrbSource[s1Reg]
							continue
						}
						if s2.tag == rTable && s2.table != nil {
							if k2, ok := tableIsConst(s2.table); ok {
								regs[d] = regInfo{tag: rTable, table: composeXorImm(s1.table, k2)}
								ldrbSource[d] = ldrbSource[s1Reg]
								continue
							}
							if ldrbSource[s1Reg] == ldrbSource[insn.Op2Reg] || (ldrbSource[s1Reg] != 0 && ldrbSource[insn.Op2Reg] == 0) || (ldrbSource[s1Reg] == 0 && ldrbSource[insn.Op2Reg] != 0) {
								regs[d] = regInfo{tag: rTable, table: composeXorTab(s1.table, s2.table)}
								ldrbSource[d] = ldrbSource[s1Reg]
								continue
							}
						}
					}
					if s2.tag == rTable && s2.table != nil && ldrbSource[insn.Op2Reg] != 0 {
						if s1.tag == rImm {
							regs[d] = regInfo{tag: rTable, table: composeXorImm(s2.table, byte(s1.val))}
							ldrbSource[d] = ldrbSource[insn.Op2Reg]
							continue
						}
						if s1.tag == rTable && s1.table != nil {
							if k1, ok := tableIsConst(s1.table); ok {
								regs[d] = regInfo{tag: rTable, table: composeXorImm(s2.table, k1)}
								ldrbSource[d] = ldrbSource[insn.Op2Reg]
								continue
							}
						}
					}
					if s1.tag == rImm && s2.tag == rImm {
						regs[d] = regInfo{tag: rImm, val: s1.val & s2val}
						ldrbSource[d] = 0
						continue
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "EON":
				s1Reg := -1
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
					s1Reg = insn.Op1Reg
				}
				if s1Reg >= 0 && isRegOrShifted(insn.Op2Type) && insn.Op2Reg >= 0 && insn.Op2Reg <= 30 {
					s1 := regs[s1Reg]
					s2 := regs[insn.Op2Reg]
					s2val := s2.val
					if insn.Op2Type == OpRegShift && (s2.tag == rImm) {
						s2val = applyShift64(s2val, insn.Op2Imm)
					}
					if s1.tag == rTable && s1.table != nil && ldrbSource[s1Reg] != 0 {
						if s2.tag == rImm {
							regs[d] = regInfo{tag: rTable, table: composeEonImm(s1.table, byte(s2val))}
							ldrbSource[d] = ldrbSource[s1Reg]
							continue
						}
						if s2.tag == rTable && s2.table != nil {
							if k2, ok := tableIsConst(s2.table); ok {
								regs[d] = regInfo{tag: rTable, table: composeEonImm(s1.table, k2)}
								ldrbSource[d] = ldrbSource[s1Reg]
								continue
							}
							if ldrbSource[s1Reg] == ldrbSource[insn.Op2Reg] || (ldrbSource[s1Reg] != 0 && ldrbSource[insn.Op2Reg] == 0) || (ldrbSource[s1Reg] == 0 && ldrbSource[insn.Op2Reg] != 0) {
								regs[d] = regInfo{tag: rTable, table: composeEonTab(s1.table, s2.table)}
								ldrbSource[d] = ldrbSource[s1Reg]
								continue
							}
						}
					}
					if s2.tag == rTable && s2.table != nil && ldrbSource[insn.Op2Reg] != 0 {
						if s1.tag == rImm {
							t := new([256]byte)
							for i := 0; i < 256; i++ {
								t[i] = byte(s1.val) ^ ^s2.table[i]
							}
							regs[d] = regInfo{tag: rTable, table: t}
							ldrbSource[d] = ldrbSource[insn.Op2Reg]
							continue
						}
					}
				}
				if s1Reg >= 0 && insn.Op2Type == OpImm {
					s1 := regs[s1Reg]
					if s1.tag == rTable && s1.table != nil && ldrbSource[s1Reg] != 0 {
						regs[d] = regInfo{tag: rTable, table: composeEonImm(s1.table, byte(insn.Op2Imm))}
						ldrbSource[d] = ldrbSource[s1Reg]
						continue
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "ORN":
				s1Reg := -1
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
					s1Reg = insn.Op1Reg
				}
				if s1Reg >= 0 && isRegOrShifted(insn.Op2Type) && insn.Op2Reg >= 0 && insn.Op2Reg <= 30 {
					s1 := regs[s1Reg]
					s2 := regs[insn.Op2Reg]
					s2val := s2.val
					if insn.Op2Type == OpRegShift && (s2.tag == rImm) {
						s2val = applyShift64(s2val, insn.Op2Imm)
					}
					if s1.tag == rTable && s1.table != nil && ldrbSource[s1Reg] != 0 {
						if s2.tag == rImm {
							regs[d] = regInfo{tag: rTable, table: composeOrnImm(s1.table, byte(s2val))}
							ldrbSource[d] = ldrbSource[s1Reg]
							continue
						}
						if s2.tag == rTable && s2.table != nil {
							if k2, ok := tableIsConst(s2.table); ok {
								regs[d] = regInfo{tag: rTable, table: composeOrnImm(s1.table, k2)}
								ldrbSource[d] = ldrbSource[s1Reg]
								continue
							}
							if ldrbSource[s1Reg] == ldrbSource[insn.Op2Reg] || (ldrbSource[s1Reg] != 0 && ldrbSource[insn.Op2Reg] == 0) || (ldrbSource[s1Reg] == 0 && ldrbSource[insn.Op2Reg] != 0) {
								regs[d] = regInfo{tag: rTable, table: composeOrnTab(s1.table, s2.table)}
								ldrbSource[d] = ldrbSource[s1Reg]
								continue
							}
						}
					}
					if s2.tag == rTable && s2.table != nil && ldrbSource[insn.Op2Reg] != 0 {
						if s1.tag == rImm {
							t := new([256]byte)
							for i := 0; i < 256; i++ {
								t[i] = byte(s1.val) | ^s2.table[i]
							}
							regs[d] = regInfo{tag: rTable, table: t}
							ldrbSource[d] = ldrbSource[insn.Op2Reg]
							continue
						}
					}
				}
				if s1Reg >= 0 && insn.Op2Type == OpImm {
					s1 := regs[s1Reg]
					if s1.tag == rTable && s1.table != nil && ldrbSource[s1Reg] != 0 {
						regs[d] = regInfo{tag: rTable, table: composeOrnImm(s1.table, byte(insn.Op2Imm))}
						ldrbSource[d] = ldrbSource[s1Reg]
						continue
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "BIC", "BICS":
				s1Reg := -1
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
					s1Reg = insn.Op1Reg
				}
				if s1Reg >= 0 && isRegOrShifted(insn.Op2Type) && insn.Op2Reg >= 0 && insn.Op2Reg <= 30 {
					s1 := regs[s1Reg]
					s2 := regs[insn.Op2Reg]
					s2val := s2.val
					if insn.Op2Type == OpRegShift && (s2.tag == rImm) {
						s2val = applyShift64(s2val, insn.Op2Imm)
					}
					if s1.tag == rTable && s1.table != nil && ldrbSource[s1Reg] != 0 {
						if s2.tag == rImm {
							regs[d] = regInfo{tag: rTable, table: composeBicImm(s1.table, byte(s2val))}
							ldrbSource[d] = ldrbSource[s1Reg]
							continue
						}
						if s2.tag == rTable && s2.table != nil {
							if k2, ok := tableIsConst(s2.table); ok {
								regs[d] = regInfo{tag: rTable, table: composeBicImm(s1.table, k2)}
								ldrbSource[d] = ldrbSource[s1Reg]
								continue
							}
							if ldrbSource[s1Reg] == ldrbSource[insn.Op2Reg] || (ldrbSource[s1Reg] != 0 && ldrbSource[insn.Op2Reg] == 0) || (ldrbSource[s1Reg] == 0 && ldrbSource[insn.Op2Reg] != 0) {
								regs[d] = regInfo{tag: rTable, table: composeBicTab(s1.table, s2.table)}
								ldrbSource[d] = ldrbSource[s1Reg]
								continue
							}
						}
					}
					if s2.tag == rTable && s2.table != nil && ldrbSource[insn.Op2Reg] != 0 {
						if s1.tag == rImm {
							t := new([256]byte)
							for i := 0; i < 256; i++ {
								t[i] = byte(s1.val) & ^s2.table[i]
							}
							regs[d] = regInfo{tag: rTable, table: t}
							ldrbSource[d] = ldrbSource[insn.Op2Reg]
							continue
						}
					}
				}
				if s1Reg >= 0 && insn.Op2Type == OpImm {
					s1 := regs[s1Reg]
					if s1.tag == rTable && s1.table != nil && ldrbSource[s1Reg] != 0 {
						regs[d] = regInfo{tag: rTable, table: composeBicImm(s1.table, byte(insn.Op2Imm))}
						ldrbSource[d] = ldrbSource[s1Reg]
						continue
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "AND", "ANDS":
				s1Reg := -1
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
					s1Reg = insn.Op1Reg
				}
				if s1Reg >= 0 && insn.Op2Type == OpImm {
					s1 := regs[s1Reg]
					key := byte(insn.Op2Imm & 0xFF)
					if s1.tag == rTable && s1.table != nil {
						regs[d] = regInfo{tag: rTable, table: composeAndImm(s1.table, key)}
						ldrbSource[d] = ldrbSource[s1Reg]
						continue
					}
				}
				if s1Reg >= 0 && isRegOrShifted(insn.Op2Type) && insn.Op2Reg >= 0 && insn.Op2Reg <= 30 {
					s1 := regs[s1Reg]
					s2 := regs[insn.Op2Reg]
					s2val := s2.val
					if insn.Op2Type == OpRegShift && (s2.tag == rImm) {
						s2val = applyShift64(s2val, insn.Op2Imm)
					}
					if s1.tag == rTable && s1.table != nil {
						if s2.tag == rImm {
							regs[d] = regInfo{tag: rTable, table: composeAndImm(s1.table, byte(s2val))}
							ldrbSource[d] = ldrbSource[s1Reg]
							continue
						}
						if s2.tag == rTable && s2.table != nil {
							if k2, ok := tableIsConst(s2.table); ok {
								regs[d] = regInfo{tag: rTable, table: composeAndImm(s1.table, k2)}
								ldrbSource[d] = ldrbSource[s1Reg]
								continue
							}
							if ldrbSource[s1Reg] == ldrbSource[insn.Op2Reg] || (ldrbSource[s1Reg] != 0 && ldrbSource[insn.Op2Reg] == 0) || (ldrbSource[s1Reg] == 0 && ldrbSource[insn.Op2Reg] != 0) {
								regs[d] = regInfo{tag: rTable, table: composeAndTab(s1.table, s2.table)}
								ldrbSource[d] = ldrbSource[s1Reg]
								continue
							}
						}
					}
					if s2.tag == rTable && s2.table != nil {
						if s1.tag == rImm {
							regs[d] = regInfo{tag: rTable, table: composeAndImm(s2.table, byte(s1.val))}
							ldrbSource[d] = ldrbSource[insn.Op2Reg]
							continue
						}
						if s1.tag == rTable && s1.table != nil {
							if k1, ok := tableIsConst(s1.table); ok {
								regs[d] = regInfo{tag: rTable, table: composeAndImm(s2.table, k1)}
								ldrbSource[d] = ldrbSource[insn.Op2Reg]
								continue
							}
						}
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "ORR":
				s1Reg := -1
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
					s1Reg = insn.Op1Reg
				}
				if insn.Op1Type == OpReg && insn.Op1Reg == 32 && isRegOrShifted(insn.Op2Type) && insn.Op2Reg >= 0 && insn.Op2Reg <= 30 {
					r := regs[insn.Op2Reg]
					if insn.Op2Type == OpRegShift && r.tag == rImm {
						r.val = applyShift64(r.val, insn.Op2Imm)
					}
					if r.tag == rTable && r.table != nil {
						regs[d] = regInfo{tag: rTable, table: cloneTable(r.table)}
					} else {
						regs[d] = r
					}
					ldrbSource[d] = ldrbSource[insn.Op2Reg]
					continue
				}
				if insn.Op2Type == OpReg && insn.Op2Reg == 32 && s1Reg >= 0 {
					sr := regs[s1Reg]
					if sr.tag == rTable && sr.table != nil {
						regs[d] = regInfo{tag: rTable, table: cloneTable(sr.table)}
					} else {
						regs[d] = sr
					}
					ldrbSource[d] = ldrbSource[s1Reg]
					continue
				}
				if s1Reg >= 0 && insn.Op2Type == OpImm {
					s1 := regs[s1Reg]
					if s1.tag == rTable && s1.table != nil {
						regs[d] = regInfo{tag: rTable, table: composeOrrImm(s1.table, byte(insn.Op2Imm))}
						ldrbSource[d] = ldrbSource[s1Reg]
						continue
					}
				}
				if s1Reg >= 0 && isRegOrShifted(insn.Op2Type) && insn.Op2Reg >= 0 && insn.Op2Reg <= 30 {
					s1 := regs[s1Reg]
					s2 := regs[insn.Op2Reg]
					s2val := s2.val
					if insn.Op2Type == OpRegShift && (s2.tag == rImm) {
						s2val = applyShift64(s2val, insn.Op2Imm)
					}
					if s1.tag == rTable && s1.table != nil {
						if s2.tag == rImm {
							regs[d] = regInfo{tag: rTable, table: composeOrrImm(s1.table, byte(s2val))}
							ldrbSource[d] = ldrbSource[s1Reg]
							continue
						}
						if s2.tag == rTable && s2.table != nil {
							if k2, ok := tableIsConst(s2.table); ok {
								regs[d] = regInfo{tag: rTable, table: composeOrrImm(s1.table, k2)}
								ldrbSource[d] = ldrbSource[s1Reg]
								continue
							}
							src1 := ldrbSource[s1Reg]
							src2 := ldrbSource[insn.Op2Reg]
							if src1 == src2 || (src1 != 0 && src2 == 0) || (src1 == 0 && src2 != 0) {
								regs[d] = regInfo{tag: rTable, table: composeOrrTab(s1.table, s2.table)}
								if src1 != 0 {
									ldrbSource[d] = src1
								} else {
									ldrbSource[d] = src2
								}
								continue
							}
						}
					}
					if s2.tag == rTable && s2.table != nil {
						if s1.tag == rImm {
							regs[d] = regInfo{tag: rTable, table: composeOrrImm(s2.table, byte(s1.val))}
							ldrbSource[d] = ldrbSource[insn.Op2Reg]
							continue
						}
						if s1.tag == rTable && s1.table != nil {
							if k1, ok := tableIsConst(s1.table); ok {
								regs[d] = regInfo{tag: rTable, table: composeOrrImm(s2.table, k1)}
								ldrbSource[d] = ldrbSource[insn.Op2Reg]
								continue
							}
						}
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "MVN":
				if isRegOrShifted(insn.Op1Type) && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
					s := regs[insn.Op1Reg]
					if s.tag == rTable && s.table != nil {
						regs[d] = regInfo{tag: rTable, table: composeMvn(s.table)}
						ldrbSource[d] = ldrbSource[insn.Op1Reg]
						continue
					}
					if s.tag == rImm {
						sval := s.val
						if insn.Op1Type == OpRegShift {
							sval = applyShift64(sval, insn.Op1Imm)
						}
						regs[d] = regInfo{tag: rImm, val: ^sval}
						ldrbSource[d] = 0
						continue
					}
				}
				regs[d] = regInfo{}
				ldrbSource[d] = 0

			case "STRB", "STURB":
				srcReg := insn.Op0Reg
				if insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
					baseReg := insn.Op1Reg
					if baseReg >= 0 && baseReg <= 30 {
						base := regs[baseReg]
						if base.tag == rAddr {
							var dstAddr uint64
							if insn.Op1Type == OpMemPost {
								dstAddr = base.val
							} else {
								dstAddr = uint64(int64(base.val) + insn.Op1Imm)
							}
							regs[baseReg] = regInfo{tag: rAddr, val: uint64(int64(base.val) + insn.Op1Imm)}
							ldrbSource[baseReg] = 0
							if srcReg >= 0 && srcReg <= 30 {
								s := regs[srcReg]
								if s.tag == rTable && s.table != nil && ldrbSource[srcReg] != 0 && m.IsDataSection(dstAddr) {
									enc := m.ReadByteAt(ldrbSource[srcReg])
									results = append(results, xorHit{
										srcAddr: ldrbSource[srcReg],
										dstAddr: dstAddr,
										plain:   s.table[enc],
									})
								}
							}
						}
					}
				} else if srcReg >= 0 && srcReg <= 30 {
					s := regs[srcReg]
					if s.tag == rTable && s.table != nil && ldrbSource[srcReg] != 0 {
						if insn.Op1Type == OpMem {
							baseReg := insn.Op1Reg
							if baseReg >= 0 && baseReg <= 30 {
								base := regs[baseReg]
								if base.tag == rAddr {
									dstAddr := uint64(int64(base.val) + insn.Op1Imm)
									if m.IsDataSection(dstAddr) {
										enc := m.ReadByteAt(ldrbSource[srcReg])
										results = append(results, xorHit{
											srcAddr: ldrbSource[srcReg],
											dstAddr: dstAddr,
											plain:   s.table[enc],
										})
									}
								}
							}
						} else if insn.Op1Type == OpMemReg {
							baseReg := insn.Op1Reg
							idxReg := int(insn.Op1Imm)
							if baseReg >= 0 && baseReg <= 30 && idxReg >= 0 && idxReg <= 30 {
								base := regs[baseReg]
								idx := regs[idxReg]
								if base.tag == rAddr && (idx.tag == rImm || idx.tag == rAddr) {
									dstAddr := base.val + idx.val
									if m.IsDataSection(dstAddr) {
										enc := m.ReadByteAt(ldrbSource[srcReg])
										results = append(results, xorHit{
											srcAddr: ldrbSource[srcReg],
											dstAddr: dstAddr,
											plain:   s.table[enc],
										})
									}
								}
							}
						}
					}
				}

			default:
				if !isNonDestMnemonic(mn) {
					regs[d] = regInfo{}
					ldrbSource[d] = 0
				}
			}
		}

		return results
	}

	regs1 := make([]regInfo, 33)
	ldrbSource1 := make([]uint64, 33)
	results := runPass(regs1, ldrbSource1)

	seen := make(map[uint64]bool, len(results))
	for _, h := range results {
		seen[h.dstAddr] = true
	}

	regs2 := make([]regInfo, 33)
	ldrbSource2 := make([]uint64, 33)
	for i, r := range regs1 {
		if r.tag == rAddr {
			regs2[i] = r
		}
	}

	pass2 := runPass(regs2, ldrbSource2)
	for _, h := range pass2 {
		if !seen[h.dstAddr] {
			results = append(results, h)
			seen[h.dstAddr] = true
		}
	}

	cffHits := collectCFFXORHits(m, insns)
	for _, h := range cffHits {
		if !seen[h.dstAddr] {
			results = append(results, h)
			seen[h.dstAddr] = true
		}
	}

	return results
}

type cffLoadRecord struct {
	reg     int
	srcAddr uint64
	table   *[256]byte
}

type cffTransformRecord struct {
	reg     int
	srcAddr uint64
	table   *[256]byte
}

func collectCFFXORHits(m *MachOBinary, insns []Instruction) []xorHit {
	const (
		rNone  = 0
		rAddr  = 1
		rImm   = 2
		rTable = 3
	)

	type regInfo struct {
		tag   int
		val   uint64
		table *[256]byte
	}

	globalLoads := make(map[uint64]cffLoadRecord)
	regs := make([]regInfo, 33)
	ldrbSource := make([]uint64, 33)

	for _, insn := range insns {
		mn := insn.Mnemonic
		d := insn.Op0Reg

		if isTerminator(mn) && mn != "BL" && mn != "BLR" {
			if mn == "RET" {
				for i := range regs {
					regs[i] = regInfo{}
					ldrbSource[i] = 0
				}
			} else {
				for i := range regs {
					if regs[i].tag != rAddr && regs[i].tag != rImm && regs[i].tag != rTable {
						regs[i] = regInfo{}
					}
					ldrbSource[i] = 0
				}
			}
			continue
		}
		if mn == "BL" || mn == "BLR" {
			for i := 0; i <= 18; i++ {
				regs[i] = regInfo{}
				ldrbSource[i] = 0
			}
			continue
		}
		if insn.Op0Type != OpReg || d < 0 || d > 30 {
			continue
		}
		switch mn {
		case "ADRP":
			regs[d] = regInfo{tag: rAddr, val: uint64(insn.Op1Imm)}
			ldrbSource[d] = 0
		case "ADR", "ADRL":
			val := uint64(insn.Op1Imm)
			if val != 0 {
				regs[d] = regInfo{tag: rAddr, val: val}
			} else {
				regs[d] = regInfo{}
			}
			ldrbSource[d] = 0
		case "ADD", "ADDS":
			if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 && insn.Op2Type == OpImm {
				src := regs[insn.Op1Reg]
				if src.tag == rAddr {
					regs[d] = regInfo{tag: rAddr, val: src.val + uint64(insn.Op2Imm)}
					ldrbSource[d] = 0
					continue
				}
				if src.tag == rImm {
					regs[d] = regInfo{tag: rImm, val: src.val + uint64(insn.Op2Imm)}
					ldrbSource[d] = 0
					continue
				}
			}
			regs[d] = regInfo{}
			ldrbSource[d] = 0
		case "SUB", "SUBS":
			if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 && insn.Op2Type == OpImm {
				src := regs[insn.Op1Reg]
				if src.tag == rAddr {
					regs[d] = regInfo{tag: rAddr, val: src.val - uint64(insn.Op2Imm)}
					ldrbSource[d] = 0
					continue
				}
			}
			regs[d] = regInfo{}
			ldrbSource[d] = 0
		case "MOV":
			if insn.Op1Type == OpImm {
				regs[d] = regInfo{tag: rImm, val: uint64(insn.Op1Imm)}
				ldrbSource[d] = 0
			} else if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
				sr := regs[insn.Op1Reg]
				if sr.tag == rTable && sr.table != nil {
					regs[d] = regInfo{tag: rTable, table: cloneTable(sr.table)}
				} else {
					regs[d] = sr
				}
				ldrbSource[d] = ldrbSource[insn.Op1Reg]
			} else {
				regs[d] = regInfo{}
				ldrbSource[d] = 0
			}
		case "MOVZ":
			if insn.Op1Type == OpImm {
				imm := uint64(insn.Op1Imm) & 0xFFFF
				shift := uint64(0)
				if insn.Op2Type == OpImm {
					shift = uint64(insn.Op2Imm)
				}
				regs[d] = regInfo{tag: rImm, val: imm << shift}
			} else {
				regs[d] = regInfo{}
			}
			ldrbSource[d] = 0
		case "MOVN":
			if insn.Op1Type == OpImm {
				imm := uint64(insn.Op1Imm) & 0xFFFF
				shift := uint64(0)
				if insn.Op2Type == OpImm {
					shift = uint64(insn.Op2Imm)
				}
				regs[d] = regInfo{tag: rImm, val: ^(imm << shift)}
			} else {
				regs[d] = regInfo{}
			}
			ldrbSource[d] = 0
		case "MOVK":
			if insn.Op1Type == OpImm {
				imm16 := uint64(insn.Op1Imm) & 0xFFFF
				shift := uint64(0)
				if insn.Op2Type == OpImm {
					shift = uint64(insn.Op2Imm)
				}
				cur := regs[d]
				if cur.tag == rImm {
					mask := uint64(0xFFFF) << shift
					regs[d] = regInfo{tag: rImm, val: (cur.val &^ mask) | (imm16 << shift)}
				} else {
					regs[d] = regInfo{tag: rImm, val: imm16 << shift}
				}
			}
			ldrbSource[d] = 0
		case "LDRB", "LDURB", "LDRSB":
			resolved := false
			if insn.Op1Type == OpMem || insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
				baseReg := insn.Op1Reg
				if baseReg >= 0 && baseReg <= 30 {
					base := regs[baseReg]
					if base.tag == rAddr {
						var addr uint64
						if insn.Op1Type == OpMemPost {
							addr = base.val
						} else {
							addr = uint64(int64(base.val) + insn.Op1Imm)
						}
						if insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
							regs[baseReg] = regInfo{tag: rAddr, val: uint64(int64(base.val) + insn.Op1Imm)}
							ldrbSource[baseReg] = 0
						}
						if m.IsDataSection(addr) {
							tbl := identityTable()
							regs[d] = regInfo{tag: rTable, table: tbl}
							ldrbSource[d] = addr
							globalLoads[insn.Addr] = cffLoadRecord{reg: d, srcAddr: addr, table: cloneTable(tbl)}
							resolved = true
						}
					}
				}
			} else if insn.Op1Type == OpMemReg {
				baseReg := insn.Op1Reg
				idxReg := int(insn.Op1Imm)
				if baseReg >= 0 && baseReg <= 30 && idxReg >= 0 && idxReg <= 30 {
					base := regs[baseReg]
					idx := regs[idxReg]
					if base.tag == rAddr && (idx.tag == rImm || idx.tag == rAddr) {
						addr := base.val + idx.val
						if m.IsDataSection(addr) {
							tbl := identityTable()
							regs[d] = regInfo{tag: rTable, table: tbl}
							ldrbSource[d] = addr
							globalLoads[insn.Addr] = cffLoadRecord{reg: d, srcAddr: addr, table: cloneTable(tbl)}
							resolved = true
						}
					}
				}
			}
			if !resolved {
				regs[d] = regInfo{}
				ldrbSource[d] = 0
			}
		default:
			if !isNonDestMnemonic(mn) {
				regs[d] = regInfo{}
				ldrbSource[d] = 0
			}
		}
	}

	if len(globalLoads) == 0 {
		return nil
	}

	byRegLoad := make(map[int][]uint64)
	for iAddr, rec := range globalLoads {
		byRegLoad[rec.reg] = append(byRegLoad[rec.reg], iAddr)
	}
	for reg := range byRegLoad {
		sort.Slice(byRegLoad[reg], func(i, j int) bool {
			return byRegLoad[reg][i] < byRegLoad[reg][j]
		})
	}

	findLoadForReg := func(reg int, beforeAddr uint64) (cffLoadRecord, bool) {
		addrs := byRegLoad[reg]
		if len(addrs) == 0 {
			return cffLoadRecord{}, false
		}
		idx := sort.Search(len(addrs), func(i int) bool { return addrs[i] >= beforeAddr })
		if idx == 0 {
			return cffLoadRecord{}, false
		}
		return globalLoads[addrs[idx-1]], true
	}

	globalTransforms := make(map[uint64]cffTransformRecord)
	var results []xorHit

	for i := range regs {
		regs[i] = regInfo{}
		ldrbSource[i] = 0
	}

	for _, insn := range insns {
		mn := insn.Mnemonic
		d := insn.Op0Reg

		if isTerminator(mn) && mn != "BL" && mn != "BLR" {
			if mn == "RET" {
				for i := range regs {
					regs[i] = regInfo{}
					ldrbSource[i] = 0
				}
			} else {
				for i := range regs {
					if regs[i].tag != rAddr && regs[i].tag != rImm && regs[i].tag != rTable {
						regs[i] = regInfo{}
					}
					ldrbSource[i] = 0
				}
			}
			continue
		}
		if mn == "BL" || mn == "BLR" {
			for i := 0; i <= 18; i++ {
				regs[i] = regInfo{}
				ldrbSource[i] = 0
			}
			continue
		}
		if insn.Op0Type != OpReg || d < 0 || d > 30 {
			continue
		}

		switch mn {
		case "ADRP":
			regs[d] = regInfo{tag: rAddr, val: uint64(insn.Op1Imm)}
			ldrbSource[d] = 0
		case "ADR", "ADRL":
			val := uint64(insn.Op1Imm)
			if val != 0 {
				regs[d] = regInfo{tag: rAddr, val: val}
			} else {
				regs[d] = regInfo{}
			}
			ldrbSource[d] = 0
		case "ADD", "ADDS":
			if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 && insn.Op2Type == OpImm {
				src := regs[insn.Op1Reg]
				if src.tag == rAddr {
					regs[d] = regInfo{tag: rAddr, val: src.val + uint64(insn.Op2Imm)}
					ldrbSource[d] = 0
					continue
				}
				if src.tag == rTable && src.table != nil && ldrbSource[insn.Op1Reg] != 0 {
					regs[d] = regInfo{tag: rTable, table: composeAddImm(src.table, byte(insn.Op2Imm))}
					ldrbSource[d] = ldrbSource[insn.Op1Reg]
					continue
				}
				if src.tag == rImm {
					regs[d] = regInfo{tag: rImm, val: src.val + uint64(insn.Op2Imm)}
					ldrbSource[d] = 0
					continue
				}
			}
			if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 &&
				isRegOrShifted(insn.Op2Type) && insn.Op2Reg >= 0 && insn.Op2Reg <= 30 {
				s1 := regs[insn.Op1Reg]
				s2 := regs[insn.Op2Reg]
				s2val := s2.val
				if insn.Op2Type == OpRegShift && s2.tag == rImm {
					s2val = applyShift64(s2val, insn.Op2Imm)
				}
				if s1.tag == rTable && s1.table != nil && ldrbSource[insn.Op1Reg] != 0 && (s2.tag == rImm || (s2.tag == rTable && s2.table != nil)) {
					if s2.tag == rImm {
						regs[d] = regInfo{tag: rTable, table: composeAddImm(s1.table, byte(s2val))}
					} else if k2, ok := tableIsConst(s2.table); ok {
						regs[d] = regInfo{tag: rTable, table: composeAddImm(s1.table, k2)}
					} else if ldrbSource[insn.Op1Reg] == ldrbSource[insn.Op2Reg] {
						regs[d] = regInfo{tag: rTable, table: composeAddTab(s1.table, s2.table)}
					} else {
						regs[d] = regInfo{}
						ldrbSource[d] = 0
						continue
					}
					ldrbSource[d] = ldrbSource[insn.Op1Reg]
					continue
				}
				if s2.tag == rTable && s2.table != nil && ldrbSource[insn.Op2Reg] != 0 && (s1.tag == rImm || (s1.tag == rTable && s1.table != nil)) {
					if s1.tag == rImm {
						regs[d] = regInfo{tag: rTable, table: composeAddImm(s2.table, byte(s1.val))}
					} else if k1, ok := tableIsConst(s1.table); ok {
						regs[d] = regInfo{tag: rTable, table: composeAddImm(s2.table, k1)}
					} else {
						regs[d] = regInfo{}
						ldrbSource[d] = 0
						continue
					}
					ldrbSource[d] = ldrbSource[insn.Op2Reg]
					continue
				}
				if s1.tag == rImm && s2.tag == rImm {
					regs[d] = regInfo{tag: rImm, val: s1.val + s2val}
					ldrbSource[d] = 0
					continue
				}
			}
			regs[d] = regInfo{}
			ldrbSource[d] = 0
		case "SUB", "SUBS":
			if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 && insn.Op2Type == OpImm {
				src := regs[insn.Op1Reg]
				if src.tag == rAddr {
					regs[d] = regInfo{tag: rAddr, val: src.val - uint64(insn.Op2Imm)}
					ldrbSource[d] = 0
					continue
				}
				if src.tag == rTable && src.table != nil && ldrbSource[insn.Op1Reg] != 0 {
					regs[d] = regInfo{tag: rTable, table: composeSubImm(src.table, byte(insn.Op2Imm))}
					ldrbSource[d] = ldrbSource[insn.Op1Reg]
					continue
				}
				if src.tag == rImm {
					regs[d] = regInfo{tag: rImm, val: src.val - uint64(insn.Op2Imm)}
					ldrbSource[d] = 0
					continue
				}
			}
			if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 &&
				isRegOrShifted(insn.Op2Type) && insn.Op2Reg >= 0 && insn.Op2Reg <= 30 {
				s1 := regs[insn.Op1Reg]
				s2 := regs[insn.Op2Reg]
				s2val := s2.val
				if insn.Op2Type == OpRegShift && s2.tag == rImm {
					s2val = applyShift64(s2val, insn.Op2Imm)
				}
				if s1.tag == rTable && s1.table != nil && ldrbSource[insn.Op1Reg] != 0 && (s2.tag == rImm || (s2.tag == rTable && s2.table != nil)) {
					if s2.tag == rImm {
						regs[d] = regInfo{tag: rTable, table: composeSubImm(s1.table, byte(s2val))}
					} else if k2, ok := tableIsConst(s2.table); ok {
						regs[d] = regInfo{tag: rTable, table: composeSubImm(s1.table, k2)}
					} else if ldrbSource[insn.Op1Reg] == ldrbSource[insn.Op2Reg] {
						regs[d] = regInfo{tag: rTable, table: composeSubTab(s1.table, s2.table)}
					} else {
						regs[d] = regInfo{}
						ldrbSource[d] = 0
						continue
					}
					ldrbSource[d] = ldrbSource[insn.Op1Reg]
					continue
				}
				if s1.tag == rImm && s2.tag == rImm {
					regs[d] = regInfo{tag: rImm, val: s1.val - s2val}
					ldrbSource[d] = 0
					continue
				}
			}
			regs[d] = regInfo{}
			ldrbSource[d] = 0
		case "MOV":
			if insn.Op1Type == OpImm {
				regs[d] = regInfo{tag: rImm, val: uint64(insn.Op1Imm)}
				ldrbSource[d] = 0
			} else if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
				sr := regs[insn.Op1Reg]
				if sr.tag == rTable && sr.table != nil {
					regs[d] = regInfo{tag: rTable, table: cloneTable(sr.table)}
				} else {
					regs[d] = sr
				}
				ldrbSource[d] = ldrbSource[insn.Op1Reg]
				if regs[d].tag == rNone && ldrbSource[d] == 0 {
					if rec, ok := findLoadForReg(insn.Op1Reg, insn.Addr); ok {
						regs[d] = regInfo{tag: rTable, table: cloneTable(rec.table)}
						ldrbSource[d] = rec.srcAddr
					}
				}
			} else {
				regs[d] = regInfo{}
				ldrbSource[d] = 0
			}
		case "MOVZ":
			if insn.Op1Type == OpImm {
				imm := uint64(insn.Op1Imm) & 0xFFFF
				shift := uint64(0)
				if insn.Op2Type == OpImm {
					shift = uint64(insn.Op2Imm)
				}
				regs[d] = regInfo{tag: rImm, val: imm << shift}
			} else {
				regs[d] = regInfo{}
			}
			ldrbSource[d] = 0
		case "MOVN":
			if insn.Op1Type == OpImm {
				imm := uint64(insn.Op1Imm) & 0xFFFF
				shift := uint64(0)
				if insn.Op2Type == OpImm {
					shift = uint64(insn.Op2Imm)
				}
				regs[d] = regInfo{tag: rImm, val: ^(imm << shift)}
			} else {
				regs[d] = regInfo{}
			}
			ldrbSource[d] = 0
		case "MOVK":
			if insn.Op1Type == OpImm {
				imm16 := uint64(insn.Op1Imm) & 0xFFFF
				shift := uint64(0)
				if insn.Op2Type == OpImm {
					shift = uint64(insn.Op2Imm)
				}
				cur := regs[d]
				if cur.tag == rImm {
					mask := uint64(0xFFFF) << shift
					regs[d] = regInfo{tag: rImm, val: (cur.val &^ mask) | (imm16 << shift)}
				} else {
					regs[d] = regInfo{tag: rImm, val: imm16 << shift}
				}
			}
			ldrbSource[d] = 0
		case "LDRB", "LDURB", "LDRSB":
			resolved := false
			if insn.Op1Type == OpMem || insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
				baseReg := insn.Op1Reg
				if baseReg >= 0 && baseReg <= 30 {
					base := regs[baseReg]
					if base.tag == rAddr {
						var addr uint64
						if insn.Op1Type == OpMemPost {
							addr = base.val
						} else {
							addr = uint64(int64(base.val) + insn.Op1Imm)
						}
						if insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
							regs[baseReg] = regInfo{tag: rAddr, val: uint64(int64(base.val) + insn.Op1Imm)}
							ldrbSource[baseReg] = 0
						}
						if m.IsDataSection(addr) {
							tbl := identityTable()
							regs[d] = regInfo{tag: rTable, table: tbl}
							ldrbSource[d] = addr
							resolved = true
						}
					}
				}
			} else if insn.Op1Type == OpMemReg {
				baseReg := insn.Op1Reg
				idxReg := int(insn.Op1Imm)
				if baseReg >= 0 && baseReg <= 30 && idxReg >= 0 && idxReg <= 30 {
					base := regs[baseReg]
					idx := regs[idxReg]
					if base.tag == rAddr && (idx.tag == rImm || idx.tag == rAddr) {
						addr := base.val + idx.val
						if m.IsDataSection(addr) {
							tbl := identityTable()
							regs[d] = regInfo{tag: rTable, table: tbl}
							ldrbSource[d] = addr
							resolved = true
						}
					}
				}
			}
			if !resolved {
				regs[d] = regInfo{}
				ldrbSource[d] = 0
			}
		case "LDR", "LDUR":
			if insn.Op1Type == OpMem || insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
				baseReg := insn.Op1Reg
				if baseReg >= 0 && baseReg <= 30 {
					base := regs[baseReg]
					if base.tag == rAddr {
						var addr uint64
						if insn.Op1Type == OpMemPost {
							addr = base.val
						} else {
							addr = uint64(int64(base.val) + insn.Op1Imm)
						}
						if insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
							regs[baseReg] = regInfo{tag: rAddr, val: uint64(int64(base.val) + insn.Op1Imm)}
							ldrbSource[baseReg] = 0
						}
						if m.IsDataSection(addr) {
							raw := binary.LittleEndian.Uint32(insn.RawBytes[:])
							isX := (raw>>30)&1 == 1
							if isX {
								b := m.ReadBytes(addr, 8)
								if b != nil {
									regs[d] = regInfo{tag: rImm, val: binary.LittleEndian.Uint64(b)}
									ldrbSource[d] = 0
									continue
								}
							} else {
								b := m.ReadBytes(addr, 4)
								if b != nil {
									regs[d] = regInfo{tag: rImm, val: uint64(binary.LittleEndian.Uint32(b))}
									ldrbSource[d] = 0
									continue
								}
							}
						}
					}
				}
			}
			regs[d] = regInfo{}
			ldrbSource[d] = 0
		case "LDRH", "LDURH":
			if insn.Op1Type == OpMem || insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
				baseReg := insn.Op1Reg
				if baseReg >= 0 && baseReg <= 30 {
					base := regs[baseReg]
					if base.tag == rAddr {
						var addr uint64
						if insn.Op1Type == OpMemPost {
							addr = base.val
						} else {
							addr = uint64(int64(base.val) + insn.Op1Imm)
						}
						if insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
							regs[baseReg] = regInfo{tag: rAddr, val: uint64(int64(base.val) + insn.Op1Imm)}
							ldrbSource[baseReg] = 0
						}
						if m.IsDataSection(addr) {
							b := m.ReadBytes(addr, 2)
							if b != nil {
								regs[d] = regInfo{tag: rImm, val: uint64(binary.LittleEndian.Uint16(b))}
								ldrbSource[d] = 0
								continue
							}
						}
					}
				}
			}
			regs[d] = regInfo{}
			ldrbSource[d] = 0
		case "EOR":
			s1Reg := -1
			if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
				s1Reg = insn.Op1Reg
			}
			if s1Reg >= 0 && insn.Op2Type == OpImm {
				s1 := regs[s1Reg]
				key := byte(insn.Op2Imm & 0xFF)
				if s1.tag == rTable && s1.table != nil && ldrbSource[s1Reg] != 0 {
					tbl := composeXorImm(s1.table, key)
					regs[d] = regInfo{tag: rTable, table: tbl}
					ldrbSource[d] = ldrbSource[s1Reg]
					globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: ldrbSource[s1Reg], table: cloneTable(tbl)}
					continue
				}
				if s1.tag == rNone && ldrbSource[s1Reg] == 0 {
					if rec, ok := findLoadForReg(s1Reg, insn.Addr); ok {
						tbl := composeXorImm(rec.table, key)
						regs[d] = regInfo{tag: rTable, table: tbl}
						ldrbSource[d] = rec.srcAddr
						globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: rec.srcAddr, table: cloneTable(tbl)}
						continue
					}
				}
				if s1.tag == rImm {
					regs[d] = regInfo{tag: rImm, val: s1.val ^ uint64(insn.Op2Imm)}
					ldrbSource[d] = 0
					continue
				}
			}
			if s1Reg >= 0 && isRegOrShifted(insn.Op2Type) && insn.Op2Reg >= 0 && insn.Op2Reg <= 30 {
				s1 := regs[s1Reg]
				s2 := regs[insn.Op2Reg]
				s2val := s2.val
				if insn.Op2Type == OpRegShift && s2.tag == rImm {
					s2val = applyShift64(s2val, insn.Op2Imm)
				}
				if s1.tag == rTable && s1.table != nil && ldrbSource[s1Reg] != 0 {
					if s2.tag == rImm {
						tbl := composeXorImm(s1.table, byte(s2val))
						regs[d] = regInfo{tag: rTable, table: tbl}
						ldrbSource[d] = ldrbSource[s1Reg]
						globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: ldrbSource[s1Reg], table: cloneTable(tbl)}
						continue
					}
					if s2.tag == rTable && s2.table != nil {
						if k2, ok := tableIsConst(s2.table); ok {
							tbl := composeXorImm(s1.table, k2)
							regs[d] = regInfo{tag: rTable, table: tbl}
							ldrbSource[d] = ldrbSource[s1Reg]
							globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: ldrbSource[s1Reg], table: cloneTable(tbl)}
							continue
						}
						if ldrbSource[s1Reg] == ldrbSource[insn.Op2Reg] || (ldrbSource[s1Reg] != 0 && ldrbSource[insn.Op2Reg] == 0) || (ldrbSource[s1Reg] == 0 && ldrbSource[insn.Op2Reg] != 0) {
							tbl := composeXorTab(s1.table, s2.table)
							regs[d] = regInfo{tag: rTable, table: tbl}
							ldrbSource[d] = ldrbSource[s1Reg]
							globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: ldrbSource[s1Reg], table: cloneTable(tbl)}
							continue
						}
					}
				}
				if s2.tag == rTable && s2.table != nil && ldrbSource[insn.Op2Reg] != 0 {
					if s1.tag == rImm {
						tbl := composeXorImm(s2.table, byte(s1.val))
						regs[d] = regInfo{tag: rTable, table: tbl}
						ldrbSource[d] = ldrbSource[insn.Op2Reg]
						globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: ldrbSource[insn.Op2Reg], table: cloneTable(tbl)}
						continue
					}
				}
				if s1.tag == rNone && ldrbSource[s1Reg] == 0 && (s2.tag == rImm || (s2.tag == rTable && s2.table != nil)) {
					if rec, ok := findLoadForReg(s1Reg, insn.Addr); ok {
						var tbl *[256]byte
						if s2.tag == rImm {
							tbl = composeXorImm(rec.table, byte(s2val))
						} else if k2, ok2 := tableIsConst(s2.table); ok2 {
							tbl = composeXorImm(rec.table, k2)
						} else {
							regs[d] = regInfo{}
							ldrbSource[d] = 0
							continue
						}
						regs[d] = regInfo{tag: rTable, table: tbl}
						ldrbSource[d] = rec.srcAddr
						globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: rec.srcAddr, table: cloneTable(tbl)}
						continue
					}
				}
				if s2.tag == rNone && ldrbSource[insn.Op2Reg] == 0 && (s1.tag == rImm || (s1.tag == rTable && s1.table != nil)) {
					if rec, ok := findLoadForReg(insn.Op2Reg, insn.Addr); ok {
						var tbl *[256]byte
						if s1.tag == rImm {
							tbl = composeXorImm(rec.table, byte(s1.val))
						} else if k1, ok2 := tableIsConst(s1.table); ok2 {
							tbl = composeXorImm(rec.table, k1)
						} else {
							regs[d] = regInfo{}
							ldrbSource[d] = 0
							continue
						}
						regs[d] = regInfo{tag: rTable, table: tbl}
						ldrbSource[d] = rec.srcAddr
						globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: rec.srcAddr, table: cloneTable(tbl)}
						continue
					}
				}
			}
			regs[d] = regInfo{}
			ldrbSource[d] = 0
		case "EON":
			s1Reg := -1
			if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
				s1Reg = insn.Op1Reg
			}
			if s1Reg >= 0 && isRegOrShifted(insn.Op2Type) && insn.Op2Reg >= 0 && insn.Op2Reg <= 30 {
				s1 := regs[s1Reg]
				s2 := regs[insn.Op2Reg]
				s2val := s2.val
				if insn.Op2Type == OpRegShift && s2.tag == rImm {
					s2val = applyShift64(s2val, insn.Op2Imm)
				}
				if s1.tag == rTable && s1.table != nil && ldrbSource[s1Reg] != 0 {
					if s2.tag == rImm {
						tbl := composeEonImm(s1.table, byte(s2val))
						regs[d] = regInfo{tag: rTable, table: tbl}
						ldrbSource[d] = ldrbSource[s1Reg]
						globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: ldrbSource[s1Reg], table: cloneTable(tbl)}
						continue
					}
					if s2.tag == rTable && s2.table != nil {
						if k2, ok := tableIsConst(s2.table); ok {
							tbl := composeEonImm(s1.table, k2)
							regs[d] = regInfo{tag: rTable, table: tbl}
							ldrbSource[d] = ldrbSource[s1Reg]
							globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: ldrbSource[s1Reg], table: cloneTable(tbl)}
							continue
						}
						if ldrbSource[s1Reg] == ldrbSource[insn.Op2Reg] || (ldrbSource[s1Reg] != 0 && ldrbSource[insn.Op2Reg] == 0) || (ldrbSource[s1Reg] == 0 && ldrbSource[insn.Op2Reg] != 0) {
							tbl := composeEonTab(s1.table, s2.table)
							regs[d] = regInfo{tag: rTable, table: tbl}
							ldrbSource[d] = ldrbSource[s1Reg]
							globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: ldrbSource[s1Reg], table: cloneTable(tbl)}
							continue
						}
					}
				}
				if s1.tag == rNone && ldrbSource[s1Reg] == 0 && (s2.tag == rImm || (s2.tag == rTable && s2.table != nil)) {
					if rec, ok := findLoadForReg(s1Reg, insn.Addr); ok {
						var tbl *[256]byte
						if s2.tag == rImm {
							tbl = composeEonImm(rec.table, byte(s2val))
						} else if k2, ok2 := tableIsConst(s2.table); ok2 {
							tbl = composeEonImm(rec.table, k2)
						} else {
							regs[d] = regInfo{}
							ldrbSource[d] = 0
							continue
						}
						regs[d] = regInfo{tag: rTable, table: tbl}
						ldrbSource[d] = rec.srcAddr
						globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: rec.srcAddr, table: cloneTable(tbl)}
						continue
					}
				}
			}
			if s1Reg >= 0 && insn.Op2Type == OpImm {
				s1 := regs[s1Reg]
				if s1.tag == rTable && s1.table != nil && ldrbSource[s1Reg] != 0 {
					tbl := composeEonImm(s1.table, byte(insn.Op2Imm))
					regs[d] = regInfo{tag: rTable, table: tbl}
					ldrbSource[d] = ldrbSource[s1Reg]
					globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: ldrbSource[s1Reg], table: cloneTable(tbl)}
					continue
				}
				if s1.tag == rNone && ldrbSource[s1Reg] == 0 {
					if rec, ok := findLoadForReg(s1Reg, insn.Addr); ok {
						tbl := composeEonImm(rec.table, byte(insn.Op2Imm))
						regs[d] = regInfo{tag: rTable, table: tbl}
						ldrbSource[d] = rec.srcAddr
						globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: rec.srcAddr, table: cloneTable(tbl)}
						continue
					}
				}
			}
			regs[d] = regInfo{}
			ldrbSource[d] = 0
		case "AND", "ANDS":
			s1Reg := -1
			if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
				s1Reg = insn.Op1Reg
			}
			if s1Reg >= 0 && insn.Op2Type == OpImm {
				s1 := regs[s1Reg]
				key := byte(insn.Op2Imm & 0xFF)
				if s1.tag == rTable && s1.table != nil {
					tbl := composeAndImm(s1.table, key)
					regs[d] = regInfo{tag: rTable, table: tbl}
					ldrbSource[d] = ldrbSource[s1Reg]
					if ldrbSource[s1Reg] != 0 {
						globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: ldrbSource[s1Reg], table: cloneTable(tbl)}
					}
					continue
				}
				if s1.tag == rNone && ldrbSource[s1Reg] == 0 {
					if rec, ok := findLoadForReg(s1Reg, insn.Addr); ok {
						tbl := composeAndImm(rec.table, key)
						regs[d] = regInfo{tag: rTable, table: tbl}
						ldrbSource[d] = rec.srcAddr
						globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: rec.srcAddr, table: cloneTable(tbl)}
						continue
					}
				}
			}
			if s1Reg >= 0 && isRegOrShifted(insn.Op2Type) && insn.Op2Reg >= 0 && insn.Op2Reg <= 30 {
				s1 := regs[s1Reg]
				s2 := regs[insn.Op2Reg]
				s2val := s2.val
				if insn.Op2Type == OpRegShift && s2.tag == rImm {
					s2val = applyShift64(s2val, insn.Op2Imm)
				}
				if s1.tag == rTable && s1.table != nil {
					if s2.tag == rImm {
						tbl := composeAndImm(s1.table, byte(s2val))
						regs[d] = regInfo{tag: rTable, table: tbl}
						ldrbSource[d] = ldrbSource[s1Reg]
						if ldrbSource[s1Reg] != 0 {
							globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: ldrbSource[s1Reg], table: cloneTable(tbl)}
						}
						continue
					}
					if s2.tag == rTable && s2.table != nil {
						if k2, ok := tableIsConst(s2.table); ok {
							tbl := composeAndImm(s1.table, k2)
							regs[d] = regInfo{tag: rTable, table: tbl}
							ldrbSource[d] = ldrbSource[s1Reg]
							if ldrbSource[s1Reg] != 0 {
								globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: ldrbSource[s1Reg], table: cloneTable(tbl)}
							}
							continue
						}
						if ldrbSource[s1Reg] == ldrbSource[insn.Op2Reg] && ldrbSource[s1Reg] != 0 {
							tbl := composeAndTab(s1.table, s2.table)
							regs[d] = regInfo{tag: rTable, table: tbl}
							ldrbSource[d] = ldrbSource[s1Reg]
							globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: ldrbSource[s1Reg], table: cloneTable(tbl)}
							continue
						}
					}
				}
				if s1.tag == rNone && ldrbSource[s1Reg] == 0 && (s2.tag == rImm || (s2.tag == rTable && s2.table != nil)) {
					if rec, ok := findLoadForReg(s1Reg, insn.Addr); ok {
						var tbl *[256]byte
						if s2.tag == rImm {
							tbl = composeAndImm(rec.table, byte(s2val))
						} else if k2, ok2 := tableIsConst(s2.table); ok2 {
							tbl = composeAndImm(rec.table, k2)
						} else {
							regs[d] = regInfo{}
							ldrbSource[d] = 0
							continue
						}
						regs[d] = regInfo{tag: rTable, table: tbl}
						ldrbSource[d] = rec.srcAddr
						globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: rec.srcAddr, table: cloneTable(tbl)}
						continue
					}
				}
			}
			regs[d] = regInfo{}
			ldrbSource[d] = 0
		case "ORR":
			s1Reg := -1
			if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
				s1Reg = insn.Op1Reg
			}
			if insn.Op1Type == OpReg && insn.Op1Reg == 32 && isRegOrShifted(insn.Op2Type) && insn.Op2Reg >= 0 && insn.Op2Reg <= 30 {
				r := regs[insn.Op2Reg]
				if insn.Op2Type == OpRegShift && r.tag == rImm {
					r.val = applyShift64(r.val, insn.Op2Imm)
				}
				if r.tag == rTable && r.table != nil {
					regs[d] = regInfo{tag: rTable, table: cloneTable(r.table)}
				} else {
					regs[d] = r
				}
				ldrbSource[d] = ldrbSource[insn.Op2Reg]
				if regs[d].tag == rNone && ldrbSource[d] == 0 {
					if rec, ok := findLoadForReg(insn.Op2Reg, insn.Addr); ok {
						regs[d] = regInfo{tag: rTable, table: cloneTable(rec.table)}
						ldrbSource[d] = rec.srcAddr
					}
				}
				continue
			}
			if insn.Op2Type == OpReg && insn.Op2Reg == 32 && s1Reg >= 0 {
				sr := regs[s1Reg]
				if sr.tag == rTable && sr.table != nil {
					regs[d] = regInfo{tag: rTable, table: cloneTable(sr.table)}
				} else {
					regs[d] = sr
				}
				ldrbSource[d] = ldrbSource[s1Reg]
				if regs[d].tag == rNone && ldrbSource[d] == 0 {
					if rec, ok := findLoadForReg(s1Reg, insn.Addr); ok {
						regs[d] = regInfo{tag: rTable, table: cloneTable(rec.table)}
						ldrbSource[d] = rec.srcAddr
					}
				}
				continue
			}
			if s1Reg >= 0 && insn.Op2Type == OpImm {
				s1 := regs[s1Reg]
				if s1.tag == rTable && s1.table != nil {
					tbl := composeOrrImm(s1.table, byte(insn.Op2Imm))
					regs[d] = regInfo{tag: rTable, table: tbl}
					ldrbSource[d] = ldrbSource[s1Reg]
					if ldrbSource[s1Reg] != 0 {
						globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: ldrbSource[s1Reg], table: cloneTable(tbl)}
					}
					continue
				}
				if s1.tag == rNone && ldrbSource[s1Reg] == 0 {
					if rec, ok := findLoadForReg(s1Reg, insn.Addr); ok {
						tbl := composeOrrImm(rec.table, byte(insn.Op2Imm))
						regs[d] = regInfo{tag: rTable, table: tbl}
						ldrbSource[d] = rec.srcAddr
						globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: rec.srcAddr, table: cloneTable(tbl)}
						continue
					}
				}
			}
			if s1Reg >= 0 && isRegOrShifted(insn.Op2Type) && insn.Op2Reg >= 0 && insn.Op2Reg <= 30 {
				s1 := regs[s1Reg]
				s2 := regs[insn.Op2Reg]
				s2val := s2.val
				if insn.Op2Type == OpRegShift && s2.tag == rImm {
					s2val = applyShift64(s2val, insn.Op2Imm)
				}
				if s1.tag == rTable && s1.table != nil {
					if s2.tag == rImm {
						tbl := composeOrrImm(s1.table, byte(s2val))
						regs[d] = regInfo{tag: rTable, table: tbl}
						ldrbSource[d] = ldrbSource[s1Reg]
						if ldrbSource[s1Reg] != 0 {
							globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: ldrbSource[s1Reg], table: cloneTable(tbl)}
						}
						continue
					}
					if s2.tag == rTable && s2.table != nil {
						if k2, ok := tableIsConst(s2.table); ok {
							tbl := composeOrrImm(s1.table, k2)
							regs[d] = regInfo{tag: rTable, table: tbl}
							ldrbSource[d] = ldrbSource[s1Reg]
							if ldrbSource[s1Reg] != 0 {
								globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: ldrbSource[s1Reg], table: cloneTable(tbl)}
							}
							continue
						}
						if ldrbSource[s1Reg] == ldrbSource[insn.Op2Reg] && ldrbSource[s1Reg] != 0 {
							tbl := composeOrrTab(s1.table, s2.table)
							regs[d] = regInfo{tag: rTable, table: tbl}
							ldrbSource[d] = ldrbSource[s1Reg]
							globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: ldrbSource[s1Reg], table: cloneTable(tbl)}
							continue
						}
					}
				}
				if s1.tag == rNone && ldrbSource[s1Reg] == 0 && (s2.tag == rImm || (s2.tag == rTable && s2.table != nil)) {
					if rec, ok := findLoadForReg(s1Reg, insn.Addr); ok {
						var tbl *[256]byte
						if s2.tag == rImm {
							tbl = composeOrrImm(rec.table, byte(s2val))
						} else if k2, ok2 := tableIsConst(s2.table); ok2 {
							tbl = composeOrrImm(rec.table, k2)
						} else {
							regs[d] = regInfo{}
							ldrbSource[d] = 0
							continue
						}
						regs[d] = regInfo{tag: rTable, table: tbl}
						ldrbSource[d] = rec.srcAddr
						globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: rec.srcAddr, table: cloneTable(tbl)}
						continue
					}
				}
			}
			regs[d] = regInfo{}
			ldrbSource[d] = 0
		case "MVN":
			if isRegOrShifted(insn.Op1Type) && insn.Op1Reg >= 0 && insn.Op1Reg <= 30 {
				s := regs[insn.Op1Reg]
				if s.tag == rTable && s.table != nil {
					tbl := composeMvn(s.table)
					regs[d] = regInfo{tag: rTable, table: tbl}
					ldrbSource[d] = ldrbSource[insn.Op1Reg]
					if ldrbSource[insn.Op1Reg] != 0 {
						globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: ldrbSource[insn.Op1Reg], table: cloneTable(tbl)}
					}
					continue
				}
				if s.tag == rImm {
					sval := s.val
					if insn.Op1Type == OpRegShift {
						sval = applyShift64(sval, insn.Op1Imm)
					}
					regs[d] = regInfo{tag: rImm, val: ^sval}
					ldrbSource[d] = 0
					continue
				}
				if s.tag == rNone && ldrbSource[insn.Op1Reg] == 0 {
					if rec, ok := findLoadForReg(insn.Op1Reg, insn.Addr); ok {
						tbl := composeMvn(rec.table)
						regs[d] = regInfo{tag: rTable, table: tbl}
						ldrbSource[d] = rec.srcAddr
						globalTransforms[insn.Addr] = cffTransformRecord{reg: d, srcAddr: rec.srcAddr, table: cloneTable(tbl)}
						continue
					}
				}
			}
			regs[d] = regInfo{}
			ldrbSource[d] = 0
		case "STRB", "STURB":
			srcReg := insn.Op0Reg
			if insn.Op1Type == OpMemPre || insn.Op1Type == OpMemPost {
				baseReg := insn.Op1Reg
				if baseReg >= 0 && baseReg <= 30 {
					base := regs[baseReg]
					if base.tag == rAddr {
						var dstAddr uint64
						if insn.Op1Type == OpMemPost {
							dstAddr = base.val
						} else {
							dstAddr = uint64(int64(base.val) + insn.Op1Imm)
						}
						regs[baseReg] = regInfo{tag: rAddr, val: uint64(int64(base.val) + insn.Op1Imm)}
						ldrbSource[baseReg] = 0
						if srcReg >= 0 && srcReg <= 30 {
							s := regs[srcReg]
							srcAddr := ldrbSource[srcReg]
							var tbl *[256]byte
							if s.tag == rTable && s.table != nil {
								tbl = s.table
							}
							if tbl == nil || srcAddr == 0 {
								if trec, ok := cffFindTransformForReg(globalTransforms, srcReg, insn.Addr); ok {
									srcAddr = trec.srcAddr
									tbl = trec.table
								} else if lrec, ok := findLoadForReg(srcReg, insn.Addr); ok {
									srcAddr = lrec.srcAddr
									tbl = lrec.table
								}
							}
							if tbl != nil && srcAddr != 0 && m.IsDataSection(dstAddr) {
								enc := m.ReadByteAt(srcAddr)
								results = append(results, xorHit{srcAddr: srcAddr, dstAddr: dstAddr, plain: tbl[enc]})
							}
						}
					}
				}
			} else if srcReg >= 0 && srcReg <= 30 {
				s := regs[srcReg]
				srcAddr := ldrbSource[srcReg]
				var tbl *[256]byte
				if s.tag == rTable && s.table != nil {
					tbl = s.table
				}
				if tbl == nil || srcAddr == 0 {
					if trec, ok := cffFindTransformForReg(globalTransforms, srcReg, insn.Addr); ok {
						srcAddr = trec.srcAddr
						tbl = trec.table
					} else if lrec, ok := findLoadForReg(srcReg, insn.Addr); ok {
						srcAddr = lrec.srcAddr
						tbl = lrec.table
					}
				}
				if tbl != nil && srcAddr != 0 {
					if insn.Op1Type == OpMem {
						baseReg := insn.Op1Reg
						if baseReg >= 0 && baseReg <= 30 {
							base := regs[baseReg]
							if base.tag == rAddr {
								dstAddr := uint64(int64(base.val) + insn.Op1Imm)
								if m.IsDataSection(dstAddr) {
									enc := m.ReadByteAt(srcAddr)
									results = append(results, xorHit{srcAddr: srcAddr, dstAddr: dstAddr, plain: tbl[enc]})
								}
							}
						}
					} else if insn.Op1Type == OpMemReg {
						baseReg := insn.Op1Reg
						idxReg := int(insn.Op1Imm)
						if baseReg >= 0 && baseReg <= 30 && idxReg >= 0 && idxReg <= 30 {
							base := regs[baseReg]
							idx := regs[idxReg]
							if base.tag == rAddr && (idx.tag == rImm || idx.tag == rAddr) {
								dstAddr := base.val + idx.val
								if m.IsDataSection(dstAddr) {
									enc := m.ReadByteAt(srcAddr)
									results = append(results, xorHit{srcAddr: srcAddr, dstAddr: dstAddr, plain: tbl[enc]})
								}
							}
						}
					}
				}
			}
		default:
			if !isNonDestMnemonic(mn) {
				regs[d] = regInfo{}
				ldrbSource[d] = 0
			}
		}
	}

	return results
}

func cffFindTransformForReg(transforms map[uint64]cffTransformRecord, reg int, beforeAddr uint64) (cffTransformRecord, bool) {
	var best uint64
	var found bool
	var bestRec cffTransformRecord
	for iAddr, rec := range transforms {
		if rec.reg == reg && iAddr < beforeAddr {
			if !found || iAddr > best {
				best = iAddr
				found = true
				bestRec = rec
			}
		}
	}
	return bestRec, found
}

func groupIntoStrings(plainMap map[uint64]byte, m *MachOBinary) []DecryptedString {
	if len(plainMap) == 0 {
		return nil
	}

	addrs := make([]uint64, 0, len(plainMap))
	for a := range plainMap {
		addrs = append(addrs, a)
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i] < addrs[j] })

	type region struct {
		start uint64
		data  []byte
	}

	const smallGap = 1

	var regions []region
	cur := region{start: addrs[0], data: []byte{plainMap[addrs[0]]}}
	for i := 1; i < len(addrs); i++ {
		expected := cur.start + uint64(len(cur.data))
		gap := int64(addrs[i]) - int64(expected)
		if gap == 0 {
			cur.data = append(cur.data, plainMap[addrs[i]])
		} else if gap > 0 && gap <= smallGap {
			fill := m.ReadBytes(expected, int(gap))
			if fill == nil {
				fill = make([]byte, int(gap))
			}
			cur.data = append(cur.data, fill...)
			cur.data = append(cur.data, plainMap[addrs[i]])
		} else {
			regions = append(regions, cur)
			cur = region{start: addrs[i], data: []byte{plainMap[addrs[i]]}}
		}
	}
	regions = append(regions, cur)

	for idx := range regions {
		for j := 0; j < len(regions[idx].data); j++ {
			addr := regions[idx].start + uint64(j)
			if p, ok := plainMap[addr]; ok {
				regions[idx].data[j] = p
			}
		}
	}

	const mergeGap = 1
	var merged []region
	mc := regions[0]
	for i := 1; i < len(regions); i++ {
		mcEnd := mc.start + uint64(len(mc.data))
		gap := int64(regions[i].start) - int64(mcEnd)
		if gap >= 0 && gap <= mergeGap {
			fill := m.ReadBytes(mcEnd, int(gap))
			if fill != nil {
				mc.data = append(mc.data, fill...)
			} else {
				pad := make([]byte, int(gap))
				mc.data = append(mc.data, pad...)
			}
			mc.data = append(mc.data, regions[i].data...)
			for j := 0; j < len(mc.data); j++ {
				addr := mc.start + uint64(j)
				if p, ok := plainMap[addr]; ok {
					mc.data[j] = p
				}
			}
		} else {
			merged = append(merged, mc)
			mc = regions[i]
		}
	}
	merged = append(merged, mc)

	var cstrings []DecryptedString
	for _, reg := range merged {
		spans := extractCStrings(reg.data)
		for _, span := range spans {
			if len(span.data) < 1 {
				continue
			}
			if !isPrintableASCII(span.data) {
				continue
			}
			cstrings = append(cstrings, DecryptedString{
				CStrVA:    reg.start + uint64(span.offset),
				ByteLen:   len(span.data),
				Encoding:  "utf-8",
				Plaintext: string(span.data),
			})
		}
	}

	sort.Slice(cstrings, func(i, j int) bool { return cstrings[i].CStrVA < cstrings[j].CStrVA })

	var results []DecryptedString
	for i := 0; i < len(cstrings); {
		cur := cstrings[i]
		i++
		for i < len(cstrings) {
			curEnd := cur.CStrVA + uint64(cur.ByteLen)
			nextStart := cstrings[i].CStrVA
			gap := int64(nextStart) - int64(curEnd)
			if gap < 0 || gap > smallGap {
				break
			}
			if gap > 0 {
				fill := m.ReadBytes(curEnd, int(gap))
				if fill == nil || !isPrintableASCII(fill) {
					break
				}
				cur.Plaintext += string(fill)
				cur.ByteLen += int(gap)
			}
			cur.Plaintext += cstrings[i].Plaintext
			cur.ByteLen += cstrings[i].ByteLen
			i++
		}
		if len(cur.Plaintext) >= 4 {
			results = append(results, cur)
		}
	}

	return results
}

func MergeFragmentedStrings(strs []DecryptedString) []DecryptedString {
	if len(strs) <= 1 {
		return strs
	}

	sort.Slice(strs, func(i, j int) bool { return strs[i].CStrVA < strs[j].CStrVA })

	const mergeGap = 1
	var result []DecryptedString
	cur := strs[0]
	for i := 1; i < len(strs); i++ {
		curEnd := cur.CStrVA + uint64(cur.ByteLen)
		gap := int64(strs[i].CStrVA) - int64(curEnd)
		if gap >= 0 && gap <= mergeGap {
			newEnd := strs[i].CStrVA + uint64(strs[i].ByteLen)
			cur.ByteLen = int(newEnd - cur.CStrVA)
			cur.Plaintext = cur.Plaintext + strs[i].Plaintext
		} else {
			result = append(result, cur)
			cur = strs[i]
		}
	}
	result = append(result, cur)
	return result
}

func isPrintableASCII(data []byte) bool {
	printable := 0
	for _, b := range data {
		if b >= 0x20 && b <= 0x7E {
			printable++
		} else if b == '\n' || b == '\r' || b == '\t' {
			printable++
		} else {
			return false
		}
	}
	return printable > 0
}
