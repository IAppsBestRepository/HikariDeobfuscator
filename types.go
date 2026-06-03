package main

type MachoSection struct {
	Name   string
	Seg    string
	Addr   uint64
	Size   uint64
	Offset uint64
	Data   []byte
}

type FuncRange struct {
	Start uint64
	End   uint64
	Name  string
}

type Instruction struct {
	Addr     uint64
	Size     uint32
	Mnemonic string
	RawBytes [4]byte
	Op0Type  int
	Op0Reg   int
	Op0Imm   int64
	Op1Type  int
	Op1Reg   int
	Op1Imm   int64
	Op2Type  int
	Op2Reg   int
	Op2Imm   int64
	Op3Type  int
	Op3Reg   int
	Op3Imm   int64
}

const (
	OpNone  = 0
	OpReg   = 1
	OpImm   = 2
	OpMem   = 3
	OpPCRel    = 4
	OpMemReg   = 5
	OpRegShift = 6
	OpMemPre   = 7
	OpMemPost  = 8

	ShiftNone = 0
	ShiftLSL  = 1
	ShiftLSR  = 2
	ShiftASR  = 3
	ShiftROR  = 4
)

type CFStringRecord struct {
	RecordVA uint64
	CStrVA   uint64
	Length   uint64
	ByteLen  int
	InData   bool
	Unicode  bool
	CellWidth int
}

type RegValue struct {
	Tag     int
	Val     uint64
	Table   [256]byte
	SrcAddr uint64
}

const (
	TagNone     = 0
	TagAddr     = 1
	TagImm      = 2
	TagTable    = 3
	TagConst    = 4
	TagIndirect = 5
)

type DecryptedString struct {
	RecordVA    uint64
	CStrVA      uint64
	Plaintext   string
	Encoding    string
	ByteLen     int
	MissingBytes int
	Consumers   []uint64
}

type ConstantPair struct {
	CallSiteVA uint64
	EVA        uint64
	KVA        uint64
	Width      int
	EValue     uint64
	KValue     uint64
	Recovered  uint64
}

type IndirectBranchSite struct {
	BrVA     uint64
	TargetVA uint64
	Index    int
	Key      uint64
}

type BasicBlock struct {
	Start uint64
	End   uint64
	Succs []uint64
	Preds []uint64
}

type CFGRecovery struct {
	FuncVA      uint64
	HubVA       uint64
	StateOffset int
	Cases       map[uint32]uint64
	Edges       [][2]uint64
	Unresolved  []uint32
}

type BCFGate struct {
	GateVA     uint64
	LiveArmVA  uint64
	DeadArmVA  uint64
	Confidence float64
}

type DecryptionStub struct {
	FuncAddr  uint64
	StubStart uint64
	StubEnd   uint64
	SkipLabel uint64
	GuardAddr uint64
	EncAddr   uint64
	DecAddr   uint64
	StringLen int
	Unrolled  bool
}

type Patch struct {
	FileOffset uint64
	Original   []byte
	Patched    []byte
	Desc       string
}

type PassResult struct {
	Name    string
	OK      bool
	Count   int
	Elapsed float64
	Error   string
}

type DeobfResult struct {
	InputFile      string
	Arch           string
	Strings        []DecryptedString
	StubStrings    []DecryptedString
	Constants      []ConstantPair
	IndBranch      []IndirectBranchSite
	CFGResults     []CFGRecovery
	BCFGates       []BCFGate
	FCOCalls       []FCOCall
	AntiDebugSites []AntiDebugSite
	AntiHookSites    int
	EncryptedRegions int
	DecryptionStubs  int
	Patches        []Patch
	Passes         []PassResult
}
