package main

import (
	"encoding/binary"
	"reflect"
	"strings"

	"golang.org/x/arch/arm64/arm64asm"
)

func regFromArm64(arg arm64asm.Arg) (int, bool) {
	switch v := arg.(type) {
	case arm64asm.Reg:
		return regNumFromReg(v)
	case arm64asm.RegSP:
		return regNumFromRegSP(v)
	case arm64asm.RegExtshiftAmount:
		r := readUnexportedReg(v)
		return regNumFromReg(r)
	}
	return 0, false
}

func regNumFromReg(r arm64asm.Reg) (int, bool) {
	switch {
	case r >= arm64asm.W0 && r <= arm64asm.W30:
		return int(r - arm64asm.W0), true
	case r == arm64asm.WZR:
		return 32, true
	case r >= arm64asm.X0 && r <= arm64asm.X30:
		return int(r - arm64asm.X0), true
	case r == arm64asm.XZR:
		return 32, true
	}
	return 0, false
}

func regNumFromRegSP(r arm64asm.RegSP) (int, bool) {
	reg := arm64asm.Reg(r)
	if reg == arm64asm.WSP || reg == arm64asm.SP {
		return 31, true
	}
	return regNumFromReg(reg)
}

func readUnexportedReg(rea arm64asm.RegExtshiftAmount) arm64asm.Reg {
	v := reflect.ValueOf(rea)
	f := v.FieldByName("reg")
	return arm64asm.Reg(f.Uint())
}

func readRegExtShift(rea arm64asm.RegExtshiftAmount) (arm64asm.Reg, int, uint8) {
	v := reflect.ValueOf(rea)
	r := arm64asm.Reg(v.FieldByName("reg").Uint())
	es := int(v.FieldByName("extShift").Uint())
	amt := uint8(v.FieldByName("amount").Uint())

	shiftType := ShiftNone
	switch es {
	case 9:
		shiftType = ShiftLSL
	case 10:
		shiftType = ShiftLSR
	case 11:
		shiftType = ShiftASR
	case 12:
		shiftType = ShiftROR
	}
	return r, shiftType, amt
}

func readMemImmOffset(m arm64asm.MemImmediate) int32 {
	v := reflect.ValueOf(m)
	f := v.FieldByName("imm")
	return int32(f.Int())
}

func readImmShiftValues(is arm64asm.ImmShift) (uint16, uint8) {
	v := reflect.ValueOf(is)
	immField := v.FieldByName("imm")
	shiftField := v.FieldByName("shift")
	return uint16(immField.Uint()), uint8(shiftField.Uint())
}

func parseOperand(arg arm64asm.Arg, addr uint64) (opType int, reg int, imm int64) {
	if arg == nil {
		return OpNone, 0, 0
	}
	switch v := arg.(type) {
	case arm64asm.Reg:
		if n, ok := regNumFromReg(v); ok {
			return OpReg, n, 0
		}
		return OpReg, int(v), 0
	case arm64asm.RegSP:
		if n, ok := regNumFromRegSP(v); ok {
			return OpReg, n, 0
		}
		return OpReg, int(v), 0
	case arm64asm.RegExtshiftAmount:
		r, shiftType, amount := readRegExtShift(v)
		n, ok := regNumFromReg(r)
		if !ok {
			n = int(r)
		}
		if shiftType != ShiftNone && amount > 0 {
			return OpRegShift, n, int64(shiftType)<<8 | int64(amount)
		}
		return OpReg, n, 0
	case arm64asm.PCRel:
		target := addr + uint64(int64(v))
		return OpPCRel, 0, int64(target)
	case arm64asm.MemImmediate:
		baseReg := 0
		if n, ok := regNumFromRegSP(v.Base); ok {
			baseReg = n
		}
		offset := readMemImmOffset(v)
		switch v.Mode {
		case arm64asm.AddrPreIndex:
			return OpMemPre, baseReg, int64(offset)
		case arm64asm.AddrPostIndex:
			return OpMemPost, baseReg, int64(offset)
		default:
			return OpMem, baseReg, int64(offset)
		}
	case arm64asm.MemExtend:
		baseReg := 0
		if n, ok := regNumFromRegSP(v.Base); ok {
			baseReg = n
		}
		idxReg := int64(-1)
		if n, ok := regNumFromReg(v.Index); ok {
			idxReg = int64(n)
		}
		return OpMemReg, baseReg, idxReg
	case arm64asm.Imm:
		return OpImm, 0, int64(v.Imm)
	case arm64asm.Imm64:
		return OpImm, 0, int64(v.Imm)
	case arm64asm.ImmShift:
		immVal, shift := readImmShiftValues(v)
		val := int64(immVal)
		if shift > 0 && shift < 128 {
			val <<= shift
		}
		return OpImm, 0, val
	case arm64asm.Imm_hint:
		return OpImm, 0, int64(v)
	case arm64asm.Imm_clrex:
		return OpImm, 0, int64(v)
	case arm64asm.Imm_dcps:
		return OpImm, 0, int64(v)
	case arm64asm.Imm_option:
		return OpImm, 0, int64(v)
	case arm64asm.Imm_prfop:
		return OpImm, 0, int64(v)
	case arm64asm.Imm_fp:
		return OpImm, 0, 0
	case arm64asm.Cond:
		return OpImm, 0, int64(v.Value)
	}
	return OpNone, 0, 0
}

func DecodeInstruction(data []byte, addr uint64) (Instruction, bool) {
	if len(data) < 4 {
		return Instruction{}, false
	}
	inst, err := arm64asm.Decode(data[:4])
	if err != nil {
		return Instruction{}, false
	}
	if inst.Op == 0 {
		return Instruction{Addr: addr, Size: 4, Mnemonic: "UNK"}, false
	}
	mn := strings.ToUpper(inst.Op.String())
	var raw [4]byte
	copy(raw[:], data[:4])

	pcAddr := addr
	if mn == "ADRP" {
		pcAddr = addr & ^uint64(0xFFF)
	}
	op0Type, op0Reg, op0Imm := parseOperand(inst.Args[0], pcAddr)
	op1Type, op1Reg, op1Imm := parseOperand(inst.Args[1], pcAddr)
	op2Type, op2Reg, op2Imm := parseOperand(inst.Args[2], pcAddr)
	op3Type, op3Reg, op3Imm := parseOperand(inst.Args[3], pcAddr)

	return Instruction{
		Addr:     addr,
		Size:     4,
		Mnemonic: mn,
		RawBytes: raw,
		Op0Type:  op0Type,
		Op0Reg:   op0Reg,
		Op0Imm:   op0Imm,
		Op1Type:  op1Type,
		Op1Reg:   op1Reg,
		Op1Imm:   op1Imm,
		Op2Type:  op2Type,
		Op2Reg:   op2Reg,
		Op2Imm:   op2Imm,
		Op3Type:  op3Type,
		Op3Reg:   op3Reg,
		Op3Imm:   op3Imm,
	}, true
}

func WalkInstructions(m *MachOBinary, start, end uint64) []Instruction {
	var result []Instruction
	for addr := start; addr < end; addr += 4 {
		data := m.ReadBytes(addr, 4)
		if data == nil {
			continue
		}
		if insn, ok := DecodeInstruction(data, addr); ok {
			result = append(result, insn)
		}
	}
	return result
}

func IsBranch(mn string) bool {
	switch mn {
	case "B", "BL", "BR", "BLR", "RET", "CBZ", "CBNZ", "TBZ", "TBNZ":
		return true
	}
	if strings.HasPrefix(mn, "B.") {
		return true
	}
	return false
}

func IsReturn(mn string) bool {
	return mn == "RET"
}

func IsConditionalBranch(mn string) bool {
	switch mn {
	case "CBZ", "CBNZ", "TBZ", "TBNZ":
		return true
	}
	if strings.HasPrefix(mn, "B.") {
		return true
	}
	return false
}

func BranchTarget(insn Instruction) (uint64, bool) {
	mn := insn.Mnemonic
	switch {
	case mn == "B" || mn == "BL" || strings.HasPrefix(mn, "B."):
		if insn.Op0Type == OpPCRel {
			return uint64(insn.Op0Imm), true
		}
		return 0, false
	case mn == "CBZ" || mn == "CBNZ":
		if insn.Op1Type == OpPCRel {
			return uint64(insn.Op1Imm), true
		}
		return 0, false
	case mn == "TBZ" || mn == "TBNZ":
		if insn.Op2Type == OpPCRel {
			return uint64(insn.Op2Imm), true
		}
		return 0, false
	}
	return 0, false
}

func FindBasicBlocks(insns []Instruction) []BasicBlock {
	if len(insns) == 0 {
		return nil
	}

	leaders := make(map[uint64]bool)
	leaders[insns[0].Addr] = true

	addrSet := make(map[uint64]int, len(insns))
	for i, insn := range insns {
		addrSet[insn.Addr] = i
	}

	for i, insn := range insns {
		if IsBranch(insn.Mnemonic) {
			if target, ok := BranchTarget(insn); ok {
				if _, exists := addrSet[target]; exists {
					leaders[target] = true
				}
			}
			if i+1 < len(insns) {
				leaders[insns[i+1].Addr] = true
			}
		}
	}

	seen := make(map[uint64]bool, len(leaders))
	var sortedLeaders []uint64
	for _, insn := range insns {
		if leaders[insn.Addr] && !seen[insn.Addr] {
			sortedLeaders = append(sortedLeaders, insn.Addr)
			seen[insn.Addr] = true
		}
	}

	blocks := make([]BasicBlock, len(sortedLeaders))
	leaderToBlock := make(map[uint64]int, len(sortedLeaders))
	for i, l := range sortedLeaders {
		blocks[i].Start = l
		leaderToBlock[l] = i
	}
	for i := 0; i < len(blocks)-1; i++ {
		blocks[i].End = blocks[i+1].Start
	}
	if len(insns) > 0 {
		last := insns[len(insns)-1]
		blocks[len(blocks)-1].End = last.Addr + uint64(last.Size)
	}

	for bi := range blocks {
		bb := &blocks[bi]
		var lastInsn *Instruction
		for j := range insns {
			if insns[j].Addr >= bb.Start && insns[j].Addr < bb.End {
				lastInsn = &insns[j]
			}
		}
		if lastInsn == nil {
			continue
		}
		if IsBranch(lastInsn.Mnemonic) {
			if target, ok := BranchTarget(*lastInsn); ok {
				if _, exists := leaderToBlock[target]; exists {
					bb.Succs = append(bb.Succs, target)
				}
			}
			needsFallthrough := false
			switch {
			case IsReturn(lastInsn.Mnemonic):
			case lastInsn.Mnemonic == "B" || lastInsn.Mnemonic == "BR":
			case IsConditionalBranch(lastInsn.Mnemonic):
				needsFallthrough = true
			case lastInsn.Mnemonic == "BL" || lastInsn.Mnemonic == "BLR":
				needsFallthrough = true
			}
			if needsFallthrough {
				ft := lastInsn.Addr + uint64(lastInsn.Size)
				if _, exists := leaderToBlock[ft]; exists {
					bb.Succs = append(bb.Succs, ft)
				}
			}
		} else {
			fallthrough_ := lastInsn.Addr + uint64(lastInsn.Size)
			if _, exists := leaderToBlock[fallthrough_]; exists {
				bb.Succs = append(bb.Succs, fallthrough_)
			}
		}
	}

	for bi := range blocks {
		for _, succ := range blocks[bi].Succs {
			if si, ok := leaderToBlock[succ]; ok {
				blocks[si].Preds = append(blocks[si].Preds, blocks[bi].Start)
			}
		}
	}

	return blocks
}

func IsLoad(mn string) bool {
	switch mn {
	case "LDR", "LDUR", "LDRB", "LDURB", "LDRH", "LDURH",
		"LDRSB", "LDRSH", "LDRSW", "LDP":
		return true
	}
	return false
}

func IsStore(mn string) bool {
	switch mn {
	case "STR", "STUR", "STRB", "STURB", "STRH", "STURH", "STP":
		return true
	}
	return false
}

func LoadWidth(mn string, isXReg bool) int {
	switch mn {
	case "LDRB", "STRB", "LDURB", "STURB", "LDRSB":
		return 1
	case "LDRH", "STRH", "LDURH", "STURH", "LDRSH":
		return 2
	case "LDRSW":
		return 4
	case "LDR", "STR", "LDUR", "STUR":
		if isXReg {
			return 8
		}
		return 4
	case "LDP", "STP":
		if isXReg {
			return 8
		}
		return 4
	}
	return 0
}

func IsLogical(mn string) bool {
	switch mn {
	case "AND", "ANDS", "ORR", "EOR", "ORN", "EON", "BIC", "MVN":
		return true
	}
	return false
}

func IsAtomicLoad(mn string) bool {
	switch mn {
	case "LDAR", "LDAXR", "LDAPR", "LDARB", "LDAXRB":
		return true
	}
	return false
}

func IsAtomicStore(mn string) bool {
	switch mn {
	case "STLR", "STLXR", "STLRB", "STLXRB":
		return true
	}
	return false
}

func IsMoveImm(mn string) bool {
	switch mn {
	case "MOV", "MOVZ", "MOVN", "MOVK":
		return true
	}
	return false
}

func IsNOP(insn Instruction) bool {
	enc := InsnBytes(insn)
	if enc == 0xD503201F {
		return true
	}
	if insn.Mnemonic == "B" && insn.Op0Type == OpPCRel && uint64(insn.Op0Imm) == insn.Addr+4 {
		return true
	}
	return false
}

func InsnBytes(insn Instruction) uint32 {
	return binary.LittleEndian.Uint32(insn.RawBytes[:])
}
