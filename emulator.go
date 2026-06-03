package main

import (
	"encoding/binary"
	"strings"
)

var IdentityTable [256]byte

func init() {
	for i := 0; i < 256; i++ {
		IdentityTable[i] = byte(i)
	}
}

type Emulator struct {
	Binary    *MachOBinary
	Regs      [33]RegValue
	Stack     map[int64]RegValue
	EncBytes  map[uint64]bool
	Results   map[uint64]map[byte]bool
	FrameBase uint64
}

func NewEmulator(m *MachOBinary, encBytes map[uint64]bool) *Emulator {
	e := &Emulator{
		Binary:    m,
		Stack:     make(map[int64]RegValue),
		EncBytes:  encBytes,
		Results:   make(map[uint64]map[byte]bool),
		FrameBase: 0x100000000000,
	}
	return e
}

func (e *Emulator) Reset() {
	for i := range e.Regs {
		e.Regs[i] = RegValue{}
	}
	for k := range e.Stack {
		delete(e.Stack, k)
	}
}

func applyEOR(a, b byte) byte { return a ^ b }
func applyAND(a, b byte) byte { return a & b }
func applyORR(a, b byte) byte { return a | b }
func applyORN(a, b byte) byte { return a | (^b) }
func applyEON(a, b byte) byte { return a ^ (^b) }
func applyBIC(a, b byte) byte { return a & (^b) }

func constTable(c byte) [256]byte {
	var t [256]byte
	for i := range t {
		t[i] = c
	}
	return t
}

func (e *Emulator) regToTable(r RegValue) ([256]byte, bool) {
	switch r.Tag {
	case TagTable:
		return r.Table, true
	case TagConst:
		return constTable(byte(r.Val & 0xFF)), true
	case TagImm:
		return constTable(byte(r.Val & 0xFF)), true
	default:
		return [256]byte{}, false
	}
}

func (e *Emulator) ComposeLogical(a, b RegValue, op func(byte, byte) byte) RegValue {
	if a.Tag == TagNone || b.Tag == TagNone {
		return RegValue{}
	}
	if a.Tag == TagAddr || b.Tag == TagAddr || a.Tag == TagIndirect || b.Tag == TagIndirect {
		return RegValue{}
	}

	aIsConst := a.Tag == TagConst || a.Tag == TagImm
	bIsConst := b.Tag == TagConst || b.Tag == TagImm

	if aIsConst && bIsConst {
		return RegValue{Tag: TagConst, Val: uint64(op(byte(a.Val&0xFF), byte(b.Val&0xFF)))}
	}

	t1, ok1 := e.regToTable(a)
	t2, ok2 := e.regToTable(b)
	if !ok1 || !ok2 {
		return RegValue{}
	}

	var out [256]byte
	for i := 0; i < 256; i++ {
		out[i] = op(t1[i], t2[i])
	}
	var srcAddr uint64
	if a.SrcAddr != 0 {
		srcAddr = a.SrcAddr
	} else if b.SrcAddr != 0 {
		srcAddr = b.SrcAddr
	}
	return RegValue{Tag: TagTable, Table: out, SrcAddr: srcAddr}
}

func (e *Emulator) isFrame(addr uint64) bool {
	return addr >= e.FrameBase-0x10000000 && addr < e.FrameBase+0x10000000
}

func (e *Emulator) frameSlot(addr uint64) int64 {
	return int64(addr) - int64(e.FrameBase)
}

func isMemOp(opType int) bool {
	return opType == OpMem || opType == OpMemPre || opType == OpMemPost
}

func (e *Emulator) resolveAndWriteback(opType int, baseReg int, imm int64) (uint64, bool) {
	if baseReg < 0 || baseReg > 32 {
		return 0, false
	}
	base := e.Regs[baseReg]
	if base.Tag != TagAddr && base.Tag != TagIndirect {
		return 0, false
	}
	var addr uint64
	if opType == OpMemPost {
		addr = base.Val
	} else {
		addr = uint64(int64(base.Val) + imm)
	}
	if opType == OpMemPre || opType == OpMemPost {
		e.Regs[baseReg] = RegValue{Tag: base.Tag, Val: uint64(int64(base.Val) + imm)}
	}
	return addr, true
}

func (e *Emulator) resolveMemAddr(insn Instruction, baseReg int) (uint64, bool) {
	if insn.Op1Type == OpMemReg {
		if baseReg < 0 || baseReg > 32 {
			return 0, false
		}
		base := e.Regs[baseReg]
		if base.Tag != TagAddr && base.Tag != TagIndirect {
			return 0, false
		}
		idxReg := int(insn.Op1Imm)
		if idxReg >= 0 && idxReg <= 30 {
			idx := e.Regs[idxReg]
			if idx.Tag == TagImm || idx.Tag == TagConst || idx.Tag == TagAddr {
				return base.Val + idx.Val, true
			}
		}
		return 0, false
	}
	if isMemOp(insn.Op1Type) {
		return e.resolveAndWriteback(insn.Op1Type, baseReg, insn.Op1Imm)
	}
	return 0, false
}

func (e *Emulator) resolveLoadAddr(insn Instruction) (uint64, bool) {
	if insn.Op1Type == OpMemReg {
		baseReg := insn.Op1Reg
		if baseReg < 0 || baseReg > 32 {
			return 0, false
		}
		base := e.Regs[baseReg]
		if base.Tag != TagAddr && base.Tag != TagIndirect {
			return 0, false
		}
		idxReg := int(insn.Op1Imm)
		if idxReg >= 0 && idxReg <= 30 {
			idx := e.Regs[idxReg]
			if idx.Tag == TagImm || idx.Tag == TagConst || idx.Tag == TagAddr {
				return base.Val + idx.Val, true
			}
		}
		return 0, false
	}
	if isMemOp(insn.Op1Type) {
		return e.resolveAndWriteback(insn.Op1Type, insn.Op1Reg, insn.Op1Imm)
	}
	return 0, false
}

func (e *Emulator) resolveStoreAddr(insn Instruction) (uint64, bool) {
	if insn.Op1Type == OpMemReg {
		baseReg := insn.Op1Reg
		if baseReg < 0 || baseReg > 32 {
			return 0, false
		}
		base := e.Regs[baseReg]
		if base.Tag != TagAddr && base.Tag != TagIndirect {
			return 0, false
		}
		idxReg := int(insn.Op1Imm)
		if idxReg >= 0 && idxReg <= 30 {
			idx := e.Regs[idxReg]
			if idx.Tag == TagImm || idx.Tag == TagConst || idx.Tag == TagAddr {
				return base.Val + idx.Val, true
			}
		}
		return 0, false
	}
	if isMemOp(insn.Op1Type) {
		return e.resolveAndWriteback(insn.Op1Type, insn.Op1Reg, insn.Op1Imm)
	}
	return 0, false
}

func (e *Emulator) CommitByte(addr uint64, reg RegValue) {
	if _, isEnc := e.EncBytes[addr]; !isEnc {
		return
	}
	if e.Results[addr] == nil {
		e.Results[addr] = make(map[byte]bool)
	}
	switch reg.Tag {
	case TagTable:
		readAddr := addr
		if reg.SrcAddr != 0 && reg.SrcAddr != addr {
			readAddr = reg.SrcAddr
		}
		enc := e.Binary.ReadByteAt(readAddr)
		e.Results[addr][reg.Table[enc]] = true
	case TagConst, TagImm:
		e.Results[addr][byte(reg.Val&0xFF)] = true
	}
}

func isSPReg(r int) bool {
	return r == 31
}

func (e *Emulator) applyRegShift(s RegValue, shiftImm int64) RegValue {
	shiftType := int(shiftImm >> 8)
	amount := uint(shiftImm & 0xFF)
	if amount == 0 && shiftType == ShiftNone {
		return s
	}
	switch s.Tag {
	case TagConst, TagImm:
		v := applyShift64(s.Val, shiftImm)
		return RegValue{Tag: TagConst, Val: uint64(byte(v))}
	case TagTable:
		var t [256]byte
		for i := 0; i < 256; i++ {
			t[i] = byte(applyShift64(uint64(s.Table[i]), shiftImm))
		}
		return RegValue{Tag: TagTable, Table: t}
	default:
		return RegValue{}
	}
}

func (e *Emulator) applyShiftToValue(s RegValue, shiftAmt uint64, left bool) RegValue {
	if shiftAmt >= 64 {
		return RegValue{Tag: TagConst, Val: 0}
	}
	switch s.Tag {
	case TagConst, TagImm:
		var v uint64
		if left {
			v = (s.Val << shiftAmt) & 0xFF
		} else {
			v = (s.Val >> shiftAmt) & 0xFF
		}
		return RegValue{Tag: TagConst, Val: v}
	case TagTable:
		var t [256]byte
		for i := 0; i < 256; i++ {
			if left {
				t[i] = byte((uint64(s.Table[i]) << shiftAmt) & 0xFF)
			} else {
				t[i] = byte((uint64(s.Table[i]) >> shiftAmt) & 0xFF)
			}
		}
		return RegValue{Tag: TagTable, Table: t}
	default:
		return RegValue{}
	}
}

func (e *Emulator) Step(insn Instruction) {
	mn := strings.ToUpper(insn.Mnemonic)
	d := insn.Op0Reg

	switch mn {
	case "ADRP":
		if insn.Op0Type == OpReg && d >= 0 && d <= 32 {
			val := uint64(insn.Op1Imm)
			if val == 0 && insn.Op1Type == OpPCRel {
				val = uint64(insn.Op1Imm)
			}
			if val == 0 {
				val = insn.Addr & ^uint64(0xFFF)
			}
			e.Regs[d] = RegValue{Tag: TagAddr, Val: val}
		}
		return

	case "ADR", "ADRL":
		if insn.Op0Type == OpReg && d >= 0 && d <= 32 {
			val := uint64(insn.Op1Imm)
			if val != 0 {
				e.Regs[d] = RegValue{Tag: TagAddr, Val: val}
			} else {
				e.Regs[d] = RegValue{}
			}
		}
		return

	case "ADD", "ADDS":
		if insn.Op0Type != OpReg || d < 0 || d > 32 {
			return
		}
		if insn.Op1Type == OpReg && isSPReg(insn.Op1Reg) && insn.Op2Type == OpImm {
			imm := uint64(insn.Op2Imm)
			e.Regs[d] = RegValue{Tag: TagAddr, Val: e.FrameBase + imm}
			return
		}
		if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 32 {
			s1 := e.Regs[insn.Op1Reg]
			if insn.Op2Type == OpImm {
				imm := uint64(insn.Op2Imm)
				if s1.Tag == TagAddr || s1.Tag == TagIndirect {
					e.Regs[d] = RegValue{Tag: s1.Tag, Val: s1.Val + imm}
					return
				}
			}
		}
		e.Regs[d] = RegValue{}
		return

	case "SUB", "SUBS":
		if insn.Op0Type != OpReg || d < 0 || d > 32 {
			return
		}
		if insn.Op1Type == OpReg && isSPReg(insn.Op1Reg) && insn.Op2Type == OpImm {
			if isSPReg(d) {
				return
			}
			imm := uint64(insn.Op2Imm)
			e.Regs[d] = RegValue{Tag: TagAddr, Val: e.FrameBase - imm}
			return
		}
		if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 32 {
			s1 := e.Regs[insn.Op1Reg]
			if insn.Op2Type == OpImm {
				imm := uint64(insn.Op2Imm)
				if s1.Tag == TagAddr || s1.Tag == TagIndirect {
					e.Regs[d] = RegValue{Tag: s1.Tag, Val: s1.Val - imm}
					return
				}
			}
		}
		e.Regs[d] = RegValue{}
		return

	case "NEG":
		if insn.Op0Type != OpReg || d < 0 || d > 32 {
			return
		}
		if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 32 {
			s := e.Regs[insn.Op1Reg]
			switch s.Tag {
			case TagConst, TagImm:
				e.Regs[d] = RegValue{Tag: TagConst, Val: uint64(byte(-int8(byte(s.Val & 0xFF))))}
			case TagTable:
				var t [256]byte
				for i := 0; i < 256; i++ {
					t[i] = byte(-int8(s.Table[i]))
				}
				e.Regs[d] = RegValue{Tag: TagTable, Table: t}
			default:
				e.Regs[d] = RegValue{}
			}
		} else {
			e.Regs[d] = RegValue{}
		}
		return

	case "MOV":
		if insn.Op0Type != OpReg || d < 0 || d > 32 {
			return
		}
		if insn.Op1Type == OpReg && isSPReg(insn.Op1Reg) {
			e.Regs[d] = RegValue{Tag: TagAddr, Val: e.FrameBase}
			return
		}
		if insn.Op1Type == OpImm {
			e.Regs[d] = RegValue{Tag: TagImm, Val: uint64(insn.Op1Imm) & 0xFFFFFFFFFFFFFFFF}
			return
		}
		if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 32 {
			e.Regs[d] = e.Regs[insn.Op1Reg]
			return
		}
		e.Regs[d] = RegValue{}
		return

	case "MOVZ":
		if insn.Op0Type != OpReg || d < 0 || d > 32 {
			return
		}
		if insn.Op1Type == OpImm {
			imm := uint64(insn.Op1Imm) & 0xFFFF
			shift := uint64(0)
			if insn.Op2Type == OpImm {
				shift = uint64(insn.Op2Imm)
			}
			e.Regs[d] = RegValue{Tag: TagImm, Val: imm << shift}
		} else {
			e.Regs[d] = RegValue{}
		}
		return

	case "MOVN":
		if insn.Op0Type != OpReg || d < 0 || d > 32 {
			return
		}
		if insn.Op1Type == OpImm {
			imm := uint64(insn.Op1Imm) & 0xFFFF
			shift := uint64(0)
			if insn.Op2Type == OpImm {
				shift = uint64(insn.Op2Imm)
			}
			v := ^(imm << shift)
			e.Regs[d] = RegValue{Tag: TagImm, Val: v}
		} else {
			e.Regs[d] = RegValue{}
		}
		return

	case "MOVK":
		if insn.Op0Type != OpReg || d < 0 || d > 32 {
			return
		}
		if insn.Op1Type == OpImm {
			imm16 := uint64(insn.Op1Imm) & 0xFFFF
			shift := uint64(0)
			if insn.Op2Type == OpImm {
				shift = uint64(insn.Op2Imm)
			}
			cur := e.Regs[d]
			var base uint64
			if cur.Tag == TagImm {
				base = cur.Val
			}
			mask := uint64(0xFFFF) << shift
			merged := (base &^ mask) | (imm16 << shift)
			e.Regs[d] = RegValue{Tag: TagImm, Val: merged}
		}
		return

	case "MVN":
		if insn.Op0Type != OpReg || d < 0 || d > 32 {
			return
		}
		if isRegOrShifted(insn.Op1Type) && insn.Op1Reg >= 0 && insn.Op1Reg <= 32 {
			s := e.Regs[insn.Op1Reg]
			if insn.Op1Type == OpRegShift {
				s = e.applyRegShift(s, insn.Op1Imm)
			}
			switch s.Tag {
			case TagConst:
				e.Regs[d] = RegValue{Tag: TagConst, Val: uint64(^byte(s.Val))}
			case TagImm:
				e.Regs[d] = RegValue{Tag: TagConst, Val: uint64(^byte(s.Val & 0xFF))}
			case TagTable:
				var t [256]byte
				for i := 0; i < 256; i++ {
					t[i] = ^s.Table[i]
				}
				e.Regs[d] = RegValue{Tag: TagTable, Table: t, SrcAddr: s.SrcAddr}
			default:
				e.Regs[d] = RegValue{}
			}
		} else {
			e.Regs[d] = RegValue{}
		}
		return

	case "LSL":
		if insn.Op0Type != OpReg || d < 0 || d > 32 {
			return
		}
		if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 32 && insn.Op2Type == OpImm {
			s := e.Regs[insn.Op1Reg]
			e.Regs[d] = e.applyShiftToValue(s, uint64(insn.Op2Imm), true)
		} else {
			e.Regs[d] = RegValue{}
		}
		return

	case "LSR":
		if insn.Op0Type != OpReg || d < 0 || d > 32 {
			return
		}
		if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 32 && insn.Op2Type == OpImm {
			s := e.Regs[insn.Op1Reg]
			e.Regs[d] = e.applyShiftToValue(s, uint64(insn.Op2Imm), false)
		} else {
			e.Regs[d] = RegValue{}
		}
		return

	case "MADD":
		if insn.Op0Type != OpReg || d < 0 || d > 32 {
			return
		}
		if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 32 &&
			insn.Op2Type == OpReg && insn.Op2Reg >= 0 && insn.Op2Reg <= 32 &&
			insn.Op3Type == OpReg && insn.Op3Reg >= 0 && insn.Op3Reg <= 32 {
			s1 := e.Regs[insn.Op1Reg]
			s2 := e.Regs[insn.Op2Reg]
			sa := e.Regs[insn.Op3Reg]
			s1c := s1.Tag == TagConst || s1.Tag == TagImm
			s2c := s2.Tag == TagConst || s2.Tag == TagImm
			sac := sa.Tag == TagConst || sa.Tag == TagImm
			if s1c && s2c && sac {
				v := byte((uint64(byte(s1.Val&0xFF))*uint64(byte(s2.Val&0xFF)) + uint64(byte(sa.Val&0xFF))) & 0xFF)
				e.Regs[d] = RegValue{Tag: TagConst, Val: uint64(v)}
			} else {
				e.Regs[d] = RegValue{}
			}
		} else {
			e.Regs[d] = RegValue{}
		}
		return

	case "MUL":
		if insn.Op0Type != OpReg || d < 0 || d > 32 {
			return
		}
		if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 32 &&
			insn.Op2Type == OpReg && insn.Op2Reg >= 0 && insn.Op2Reg <= 32 {
			s1 := e.Regs[insn.Op1Reg]
			s2 := e.Regs[insn.Op2Reg]
			s1c := s1.Tag == TagConst || s1.Tag == TagImm
			s2c := s2.Tag == TagConst || s2.Tag == TagImm
			if s1c && s2c {
				v := byte((uint64(byte(s1.Val&0xFF)) * uint64(byte(s2.Val&0xFF))) & 0xFF)
				e.Regs[d] = RegValue{Tag: TagConst, Val: uint64(v)}
			} else {
				e.Regs[d] = RegValue{}
			}
		} else {
			e.Regs[d] = RegValue{}
		}
		return

	case "AND":
		e.stepLogical(insn, d, applyAND)
		return
	case "ANDS":
		if insn.Op0Type == OpReg && d >= 0 && d <= 32 {
			e.stepLogical(insn, d, applyAND)
		}
		return
	case "ORR":
		if insn.Op0Type == OpReg && d >= 0 && d <= 32 &&
			insn.Op1Type == OpReg && insn.Op1Reg == 32 &&
			isRegOrShifted(insn.Op2Type) && insn.Op2Reg >= 0 && insn.Op2Reg <= 32 {
			e.Regs[d] = e.Regs[insn.Op2Reg]
			return
		}
		e.stepLogical(insn, d, applyORR)
		return
	case "EOR":
		e.stepLogical(insn, d, applyEOR)
		return
	case "ORN":
		e.stepLogical(insn, d, applyORN)
		return
	case "EON":
		e.stepLogical(insn, d, applyEON)
		return
	case "BIC":
		e.stepLogical(insn, d, applyBIC)
		return
	case "BICS":
		if insn.Op0Type == OpReg && d >= 0 && d <= 32 {
			e.stepLogical(insn, d, applyBIC)
		}
		return

	case "CSEL", "CSINC", "CSINV", "CSNEG":
		if insn.Op0Type != OpReg || d < 0 || d > 32 {
			return
		}
		var s1, s2 RegValue
		if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 32 {
			s1 = e.Regs[insn.Op1Reg]
		}
		if insn.Op2Type == OpReg && insn.Op2Reg >= 0 && insn.Op2Reg <= 32 {
			s2 = e.Regs[insn.Op2Reg]
		}

		t1, ok1 := e.regToTable(s1)
		t2, ok2 := e.regToTable(s2)

		if mn == "CSINV" && ok2 {
			for i := 0; i < 256; i++ {
				t2[i] = ^t2[i]
			}
		}
		if mn == "CSNEG" && ok2 {
			for i := 0; i < 256; i++ {
				t2[i] = byte(-int8(t2[i]))
			}
		}
		if mn == "CSINC" && ok2 {
			for i := 0; i < 256; i++ {
				t2[i] = t2[i] + 1
			}
		}

		if ok1 && ok2 {
			e.Regs[d] = RegValue{Tag: TagTable, Table: t1}
			return
		}
		if ok1 {
			e.Regs[d] = RegValue{Tag: TagTable, Table: t1}
			return
		}
		if ok2 {
			e.Regs[d] = RegValue{Tag: TagTable, Table: t2}
			return
		}
		if s1.Tag == TagImm {
			e.Regs[d] = RegValue{Tag: TagConst, Val: s1.Val & 0xFF}
			return
		}
		if s2.Tag == TagImm {
			e.Regs[d] = RegValue{Tag: TagConst, Val: s2.Val & 0xFF}
			return
		}
		e.Regs[d] = RegValue{}
		return

	case "LDAR", "LDAXR", "LDAPR":
		if insn.Op0Type == OpReg && d >= 0 && d <= 32 {
			if insn.Op1Type == OpMem {
				addr, ok := e.resolveLoadAddr(insn)
				if ok {
					if e.isFrame(addr) {
						slot := e.frameSlot(addr)
						if sv, exists := e.Stack[slot]; exists {
							e.Regs[d] = sv
						} else {
							e.Regs[d] = RegValue{}
						}
					} else {
						v := e.Binary.ReadUint32(addr)
						e.Regs[d] = RegValue{Tag: TagImm, Val: uint64(v)}
					}
				} else {
					e.Regs[d] = RegValue{}
				}
			} else {
				e.Regs[d] = RegValue{}
			}
		}
		return

	case "STLR", "STLXR":
		return

	case "LDRB", "LDURB", "LDRSB", "LDURSB":
		if insn.Op0Type != OpReg || d < 0 || d > 32 {
			return
		}
		addr, ok := e.resolveLoadAddr(insn)
		if !ok {
			e.Regs[d] = RegValue{}
			return
		}
		if e.isFrame(addr) {
			slot := e.frameSlot(addr)
			if sv, exists := e.Stack[slot]; exists {
				e.Regs[d] = sv
			} else {
				e.Regs[d] = RegValue{}
			}
			return
		}
		if e.EncBytes[addr] {
			e.Regs[d] = RegValue{Tag: TagTable, Table: IdentityTable, SrcAddr: addr}
			return
		}
		v := e.Binary.ReadByteAt(addr)
		e.Regs[d] = RegValue{Tag: TagConst, Val: uint64(v)}
		return

	case "LDRH", "LDURH", "LDRSH", "LDURSH":
		if insn.Op0Type != OpReg || d < 0 || d > 32 {
			return
		}
		addr, ok := e.resolveLoadAddr(insn)
		if !ok {
			e.Regs[d] = RegValue{}
			return
		}
		if e.isFrame(addr) {
			slot := e.frameSlot(addr)
			if sv, exists := e.Stack[slot]; exists {
				e.Regs[d] = sv
			} else {
				e.Regs[d] = RegValue{}
			}
			return
		}
		if e.EncBytes[addr] && e.EncBytes[addr+1] {
			e.Regs[d] = RegValue{Tag: TagTable, Table: IdentityTable}
			return
		}
		b := e.Binary.ReadBytes(addr, 2)
		if b != nil {
			e.Regs[d] = RegValue{Tag: TagAddr, Val: uint64(binary.LittleEndian.Uint16(b))}
		} else {
			e.Regs[d] = RegValue{}
		}
		return

	case "LDR", "LDUR":
		if insn.Op0Type != OpReg || d < 0 || d > 32 {
			return
		}
		addr, ok := e.resolveLoadAddr(insn)
		if !ok {
			e.Regs[d] = RegValue{}
			return
		}
		if e.isFrame(addr) {
			slot := e.frameSlot(addr)
			if sv, exists := e.Stack[slot]; exists {
				e.Regs[d] = sv
			} else {
				e.Regs[d] = RegValue{}
			}
			return
		}
		b := e.Binary.ReadBytes(addr, 8)
		if b != nil {
			v := binary.LittleEndian.Uint64(b)
			if v != 0 {
				e.Regs[d] = RegValue{Tag: TagAddr, Val: v}
			} else {
				e.Regs[d] = RegValue{}
			}
		} else {
			e.Regs[d] = RegValue{}
		}
		return

	case "STRB", "STURB":
		if insn.Op0Type != OpReg || insn.Op0Reg < 0 || insn.Op0Reg > 32 {
			return
		}
		src := e.Regs[insn.Op0Reg]
		addr, ok := e.resolveStoreAddr(insn)
		if !ok {
			return
		}
		if e.isFrame(addr) {
			slot := e.frameSlot(addr)
			e.Stack[slot] = src
			return
		}
		e.CommitByte(addr, src)
		return

	case "STRH", "STURH":
		if insn.Op0Type != OpReg || insn.Op0Reg < 0 || insn.Op0Reg > 32 {
			return
		}
		src := e.Regs[insn.Op0Reg]
		addr, ok := e.resolveStoreAddr(insn)
		if !ok {
			return
		}
		if e.isFrame(addr) {
			slot := e.frameSlot(addr)
			e.Stack[slot] = src
			return
		}
		e.CommitByte(addr, src)
		if src.Tag == TagImm || src.Tag == TagConst {
			hi := byte((src.Val >> 8) & 0xFF)
			e.commitConstByte(addr+1, hi)
		}
		return

	case "STR", "STUR":
		if insn.Op0Type != OpReg || insn.Op0Reg < 0 || insn.Op0Reg > 32 {
			return
		}
		src := e.Regs[insn.Op0Reg]
		addr, ok := e.resolveStoreAddr(insn)
		if !ok {
			return
		}
		if e.isFrame(addr) {
			slot := e.frameSlot(addr)
			e.Stack[slot] = src
			return
		}
		e.CommitByte(addr, src)
		return

	case "STP":
		if isMemOp(insn.Op2Type) || insn.Op2Type == OpPCRel {
			baseReg := insn.Op2Reg
			if baseReg < 0 || baseReg > 32 {
				return
			}
			base := e.Regs[baseReg]
			if base.Tag != TagAddr && base.Tag != TagIndirect {
				return
			}
			var addr uint64
			if insn.Op2Type == OpMemPost {
				addr = base.Val
			} else {
				addr = uint64(int64(base.Val) + insn.Op2Imm)
			}
			if insn.Op2Type == OpMemPre || insn.Op2Type == OpMemPost {
				e.Regs[baseReg] = RegValue{Tag: base.Tag, Val: uint64(int64(base.Val) + insn.Op2Imm)}
			}
			if e.isFrame(addr) {
				slot := e.frameSlot(addr)
				if insn.Op0Type == OpReg && insn.Op0Reg >= 0 && insn.Op0Reg <= 32 {
					e.Stack[slot] = e.Regs[insn.Op0Reg]
				}
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 32 {
					e.Stack[slot+8] = e.Regs[insn.Op1Reg]
				}
			}
		}
		return

	case "LDP":
		if isMemOp(insn.Op2Type) || insn.Op2Type == OpPCRel {
			baseReg := insn.Op2Reg
			if baseReg < 0 || baseReg > 32 {
				return
			}
			base := e.Regs[baseReg]
			if base.Tag != TagAddr && base.Tag != TagIndirect {
				return
			}
			var addr uint64
			if insn.Op2Type == OpMemPost {
				addr = base.Val
			} else {
				addr = uint64(int64(base.Val) + insn.Op2Imm)
			}
			if insn.Op2Type == OpMemPre || insn.Op2Type == OpMemPost {
				e.Regs[baseReg] = RegValue{Tag: base.Tag, Val: uint64(int64(base.Val) + insn.Op2Imm)}
			}
			if e.isFrame(addr) {
				slot := e.frameSlot(addr)
				if insn.Op0Type == OpReg && insn.Op0Reg >= 0 && insn.Op0Reg <= 32 {
					if sv, exists := e.Stack[slot]; exists {
						e.Regs[insn.Op0Reg] = sv
					} else {
						e.Regs[insn.Op0Reg] = RegValue{}
					}
				}
				if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 32 {
					if sv, exists := e.Stack[slot+8]; exists {
						e.Regs[insn.Op1Reg] = sv
					} else {
						e.Regs[insn.Op1Reg] = RegValue{}
					}
				}
			}
		}
		return

	case "UBFX", "SBFX":
		if insn.Op0Type != OpReg || d < 0 || d > 32 {
			return
		}
		if insn.Op1Type != OpReg || insn.Op1Reg < 0 || insn.Op1Reg > 32 {
			e.Regs[d] = RegValue{}
			return
		}
		s := e.Regs[insn.Op1Reg]
		lsb := insn.Op2Imm
		width := int64(0)
		if insn.Op3Type == OpImm {
			width = int64(insn.Op3Imm)
			if width == 0 {
				e.Regs[d] = RegValue{}
				return
			}
		}
		if lsb == 0 && width >= 1 && width <= 8 {
			mask := byte((1 << uint(width)) - 1)
			switch s.Tag {
			case TagTable:
				var t [256]byte
				for i := 0; i < 256; i++ {
					t[i] = s.Table[i] & mask
				}
				e.Regs[d] = RegValue{Tag: TagTable, Table: t}
			case TagConst, TagImm:
				e.Regs[d] = RegValue{Tag: TagConst, Val: uint64(byte(s.Val) & mask)}
			default:
				e.Regs[d] = RegValue{}
			}
			return
		}
		e.Regs[d] = RegValue{}
		return

	case "BFXIL":
		if insn.Op0Type != OpReg || d < 0 || d > 32 {
			return
		}
		if insn.Op1Type != OpReg || insn.Op1Reg < 0 || insn.Op1Reg > 32 {
			e.Regs[d] = RegValue{}
			return
		}
		sCur := e.Regs[d]
		sSrc := e.Regs[insn.Op1Reg]
		lsb := insn.Op2Imm
		width := int64(0)
		if insn.Op3Type == OpImm {
			width = int64(insn.Op3Imm)
		}
		if lsb == 0 && width >= 1 && width <= 8 {
			mask := byte((1 << uint(width)) - 1)
			tCur, okCur := e.regToTable(sCur)
			tSrc, okSrc := e.regToTable(sSrc)
			if okCur && okSrc {
				var t [256]byte
				for i := 0; i < 256; i++ {
					t[i] = (tCur[i] &^ mask) | (tSrc[i] & mask)
				}
				e.Regs[d] = RegValue{Tag: TagTable, Table: t}
			} else {
				e.Regs[d] = RegValue{}
			}
		} else {
			e.Regs[d] = RegValue{}
		}
		return
	}

	if isNonDestMnemonic(mn) {
		return
	}
	if insn.Op0Type == OpReg && d >= 0 && d <= 32 {
		e.Regs[d] = RegValue{}
	}
}

func (e *Emulator) stepLogical(insn Instruction, d int, op func(byte, byte) byte) {
	if insn.Op0Type != OpReg || d < 0 || d > 32 {
		return
	}
	var s1 RegValue
	if insn.Op1Type == OpReg && insn.Op1Reg >= 0 && insn.Op1Reg <= 32 {
		s1 = e.Regs[insn.Op1Reg]
	}

	var s2 RegValue
	if insn.Op2Type == OpImm {
		s2 = RegValue{Tag: TagImm, Val: uint64(insn.Op2Imm) & 0xFFFFFFFFFFFFFFFF}
	} else if isRegOrShifted(insn.Op2Type) && insn.Op2Reg >= 0 && insn.Op2Reg <= 32 {
		s2 = e.Regs[insn.Op2Reg]
		if insn.Op2Type == OpRegShift {
			s2 = e.applyRegShift(s2, insn.Op2Imm)
		}
	}

	e.Regs[d] = e.ComposeLogical(s1, s2, op)
}

func (e *Emulator) commitConstByte(addr uint64, val byte) {
	if _, isEnc := e.EncBytes[addr]; !isEnc {
		return
	}
	if e.Results[addr] == nil {
		e.Results[addr] = make(map[byte]bool)
	}
	e.Results[addr][val] = true
}

func isNonDestMnemonic(mn string) bool {
	switch mn {
	case "CMP", "CMN", "TST",
		"B", "BL", "BR", "BLR", "RET",
		"CBZ", "CBNZ", "TBZ", "TBNZ",
		"MSR", "MRS", "DMB", "ISB", "DSB",
		"NOP", "HINT", "CLREX", "YIELD", "WFE", "WFI", "SEV", "SEVL":
		return true
	}
	if len(mn) >= 2 && mn[0] == 'B' && mn[1] == '.' {
		return true
	}
	return false
}

func isBranchToNext(insn Instruction) bool {
	mn := strings.ToUpper(insn.Mnemonic)
	if mn != "B" {
		return false
	}
	if insn.Op0Type != OpPCRel {
		return false
	}
	return uint64(insn.Op0Imm) == insn.Addr+4
}

func (e *Emulator) EmulateFunction(insns []Instruction) {
	if len(insns) == 0 {
		return
	}

	bbStarts := make(map[uint64]bool)
	bbStarts[insns[0].Addr] = true
	lastTerm := false
	for i, insn := range insns {
		if lastTerm {
			bbStarts[insn.Addr] = true
			lastTerm = false
		}
		mn := strings.ToUpper(insn.Mnemonic)
		if isTerminator(mn) {
			if mn == "B" && isBranchToNext(insn) {
				continue
			}
			if i+1 < len(insns) {
				target, hasTarget := BranchTarget(insn)
				if hasTarget && target == insns[i+1].Addr && mn == "B" {
					continue
				}
			}
			lastTerm = true
		}
	}

	numPasses := 3
	if len(insns) > 500 {
		numPasses = 4
	}
	if len(insns) > 2000 {
		numPasses = 5
	}

	for pass := 0; pass < numPasses; pass++ {
		for i := range e.Regs {
			e.Regs[i] = RegValue{}
		}

		for i, insn := range insns {
			if isBranchToNext(insn) {
				continue
			}
			_ = i
			if bbStarts[insn.Addr] && pass < numPasses-1 {
				for j := 0; j < 33; j++ {
					if e.Regs[j].Tag != TagAddr && e.Regs[j].Tag != TagTable && e.Regs[j].Tag != TagConst {
						e.Regs[j] = RegValue{}
					}
				}
			}
			e.Step(insn)
		}
	}
}

func isTerminator(mn string) bool {
	switch mn {
	case "B", "RET", "BR", "BL", "BLR", "CBZ", "CBNZ", "TBZ", "TBNZ":
		return true
	}
	if len(mn) >= 2 && mn[0] == 'B' && mn[1] == '.' {
		return true
	}
	return false
}
