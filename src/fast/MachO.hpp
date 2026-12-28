#ifndef __FAST_MACHO_HPP__
#define __FAST_MACHO_HPP__

#include <cstdint>
#include <cstring>
#include <vector>

namespace fast {
namespace mo {

static constexpr uint32_t kMHMagic = 0xFEEDFACEu;
static constexpr uint32_t kCPUTypeARM = 12u;
static constexpr uint32_t kCPUSubTypeARMv7 = 9u;
static constexpr uint32_t kCPUSubTypeARMAll = 0u;

static constexpr uint32_t kMHObject = 0x1u;
static constexpr uint32_t kMHExecute = 0x2u;
static constexpr uint32_t kMHDylib = 0x6u;

static constexpr uint32_t kMHNoUndefs = 0x1u;
static constexpr uint32_t kMHDyLink = 0x4u;
static constexpr uint32_t kMHTwoLevel = 0x80u;
static constexpr uint32_t kMHForceFlat = 0x100u;
static constexpr uint32_t kMHSubsectionsViaSymbols = 0x2000u;
static constexpr uint32_t kMHBindsToWeak = 0x10000u;
static constexpr uint32_t kMHWeakDefines = 0x8000u;
static constexpr uint32_t kMHPie = 0x200000u;
static constexpr uint32_t kMHNoReexportedDylibs = 0x100000u;

static constexpr uint32_t kLCSegment = 0x1u;
static constexpr uint32_t kLCSymtab = 0x2u;
static constexpr uint32_t kLCDysymtab = 0xBu;
static constexpr uint32_t kLCLoadDylib = 0xCu;
static constexpr uint32_t kLCIdDylib = 0xDu;
static constexpr uint32_t kLCLoadDylinker = 0xEu;
static constexpr uint32_t kLCUUID = 0x1Bu;
static constexpr uint32_t kLCReexportDylib = 0x8000001Fu;
static constexpr uint32_t kLCDyldInfo = 0x22u;
static constexpr uint32_t kLCDyldInfoOnly = 0x80000022u;
static constexpr uint32_t kLCVersionMinIPhoneOS = 0x25u;
static constexpr uint32_t kLCFunctionStarts = 0x26u;
static constexpr uint32_t kLCDataInCode = 0x29u;
static constexpr uint32_t kLCSourceVersion = 0x2Au;
static constexpr uint32_t kLCMain = 0x80000028u;
static constexpr uint32_t kLCLoadWeakDylib = 0x80000018u;
static constexpr uint32_t kLCLoadUpwardDylib = 0x80000023u;
static constexpr uint32_t kLCLinkerOption = 0x2Du;
static constexpr uint32_t kLCRPath = 0x8000001Cu;
static constexpr uint32_t kLCEncryptionInfo = 0x21u;
static constexpr uint32_t kLCSegmentSplitInfo = 0x1Eu;
static constexpr uint32_t kLCSubFramework = 0x12u;
static constexpr uint32_t kLCSubUmbrella = 0x13u;
static constexpr uint32_t kLCSubClient = 0x14u;
static constexpr uint32_t kLCSubLibrary = 0x15u;
static constexpr uint32_t kLCRoutines = 0x11u;

static constexpr uint32_t kSectionTypeMask = 0xFFu;
static constexpr uint32_t kSRegular = 0x0u;
static constexpr uint32_t kSZeroFill = 0x1u;
static constexpr uint32_t kSCStringLiterals = 0x2u;
static constexpr uint32_t kS4ByteLiterals = 0x3u;
static constexpr uint32_t kS8ByteLiterals = 0x4u;
static constexpr uint32_t kSLiteralPointers = 0x5u;
static constexpr uint32_t kSNonLazySymbolPointers = 0x6u;
static constexpr uint32_t kSLazySymbolPointers = 0x7u;
static constexpr uint32_t kSSymbolStubs = 0x8u;
static constexpr uint32_t kSModInitFuncPointers = 0x9u;
static constexpr uint32_t kSModTermFuncPointers = 0xAu;
static constexpr uint32_t kSCoalesced = 0xBu;
static constexpr uint32_t kS16ByteLiterals = 0xEu;
static constexpr uint32_t kSAttrNoDeadStrip = 0x10000000u;
static constexpr uint32_t kSAttrPureInstructions = 0x80000000u;
static constexpr uint32_t kSAttrSomeInstructions = 0x00000400u;
static constexpr uint32_t kSAttrDebug = 0x02000000u;
static constexpr uint32_t kSAttrLiveSupport = 0x08000000u;

static constexpr uint8_t kNStab = 0xE0u;
static constexpr uint8_t kNPext = 0x10u;
static constexpr uint8_t kNType = 0x0Eu;
static constexpr uint8_t kNExt = 0x01u;
static constexpr uint8_t kNUndf = 0x00u;
static constexpr uint8_t kNAbs = 0x02u;
static constexpr uint8_t kNSect = 0x0Eu;
static constexpr uint8_t kNIndr = 0x0Au;
static constexpr uint16_t kNWeakRef = 0x0040u;
static constexpr uint16_t kNWeakDef = 0x0080u;
static constexpr uint16_t kNAltEntry = 0x0200u;
static constexpr uint16_t kNThumbDef = 0x0008u;
static constexpr uint16_t kNNoDeadStrip = 0x0020u;

static constexpr uint32_t kRScattered = 0x80000000u;
static constexpr uint8_t kArmRelocVanilla = 0;
static constexpr uint8_t kArmRelocPair = 1;
static constexpr uint8_t kArmRelocSectDiff = 2;
static constexpr uint8_t kArmRelocLocalSectDiff = 3;
static constexpr uint8_t kArmRelocBR24 = 5;
static constexpr uint8_t kArmThumbRelocBR22 = 6;
static constexpr uint8_t kArmThumb32BitBranch = 7;
static constexpr uint8_t kArmRelocHalf = 8;
static constexpr uint8_t kArmRelocHalfSectDiff = 9;

static constexpr uint32_t kVMProtRead = 1;
static constexpr uint32_t kVMProtWrite = 2;
static constexpr uint32_t kVMProtExecute = 4;

// Dyld rebase/bind opcodes
static constexpr uint8_t kRebaseTypePointer = 1;
static constexpr uint8_t kRebaseOpcodeDone = 0x00;
static constexpr uint8_t kRebaseOpcodeSetTypeImm = 0x10;
static constexpr uint8_t kRebaseOpcodeSetSegmentAndOffsetUleb = 0x20;
static constexpr uint8_t kRebaseOpcodeDoRebaseImmTimes = 0x50;
static constexpr uint8_t kRebaseOpcodeDoRebaseAddAddrUleb = 0x70;
static constexpr uint8_t kRebaseOpcodeDoRebaseUlebTimesSkippingUleb = 0x80;

static constexpr uint8_t kBindTypePointer = 1;
static constexpr uint8_t kBindSymbolFlagsWeakImport = 0x1;
static constexpr uint8_t kBindSymbolFlagsNonWeakDef = 0x2;
static constexpr uint8_t kBindOpcodeDone = 0x00;
static constexpr uint8_t kBindOpcodeSetDylibOrdinalImm = 0x10;
static constexpr uint8_t kBindOpcodeSetDylibOrdinalUleb = 0x20;
static constexpr uint8_t kBindOpcodeSetSymbolTrailingFlagsImm = 0x40;
static constexpr uint8_t kBindOpcodeSetTypeImm = 0x50;
static constexpr uint8_t kBindOpcodeSetAddendSleb = 0x60;
static constexpr uint8_t kBindOpcodeSetSegmentAndOffsetUleb = 0x70;
static constexpr uint8_t kBindOpcodeAddAddrUleb = 0x80;
static constexpr uint8_t kBindOpcodeDoBind = 0x90;

static constexpr uint32_t kExportFlagsKindRegular = 0x00;
static constexpr uint32_t kExportFlagsKindAbsolute = 0x02;
static constexpr uint32_t kExportFlagsWeakDef = 0x04;
static constexpr uint32_t kExportFlagsReexport = 0x08;
static constexpr uint32_t kExportFlagsStubAndResolver = 0x10;

static constexpr uint32_t kIndirectSymLocal = 0x80000000u;
static constexpr uint32_t kIndirectSymAbs = 0x40000000u;

struct MachHeader {
	uint32_t magic;
	uint32_t cputype;
	uint32_t cpusubtype;
	uint32_t filetype;
	uint32_t ncmds;
	uint32_t sizeofcmds;
	uint32_t flags;
};

struct LoadCommand {
	uint32_t cmd;
	uint32_t cmdsize;
};

struct SegmentCommand {
	uint32_t cmd;
	uint32_t cmdsize;
	char segname[16];
	uint32_t vmaddr;
	uint32_t vmsize;
	uint32_t fileoff;
	uint32_t filesize;
	uint32_t maxprot;
	uint32_t initprot;
	uint32_t nsects;
	uint32_t flags;
};

struct Section32 {
	char sectname[16];
	char segname[16];
	uint32_t addr;
	uint32_t size;
	uint32_t offset;
	uint32_t align;
	uint32_t reloff;
	uint32_t nreloc;
	uint32_t flags;
	uint32_t reserved1;
	uint32_t reserved2;
};

struct SymtabCommand {
	uint32_t cmd;
	uint32_t cmdsize;
	uint32_t symoff;
	uint32_t nsyms;
	uint32_t stroff;
	uint32_t strsize;
};

struct DysymtabCommand {
	uint32_t cmd;
	uint32_t cmdsize;
	uint32_t ilocalsym, nlocalsym;
	uint32_t iextdefsym, nextdefsym;
	uint32_t iundefsym, nundefsym;
	uint32_t tocoff, ntoc;
	uint32_t modtaboff, nmodtab;
	uint32_t extrefsymoff, nextrefsyms;
	uint32_t indirectsymoff, nindirectsyms;
	uint32_t extreloff, nextrel;
	uint32_t locreloff, nlocrel;
};

struct DylibCommand {
	uint32_t cmd;
	uint32_t cmdsize;
	uint32_t nameOffset;
	uint32_t timestamp;
	uint32_t currentVersion;
	uint32_t compatibilityVersion;
};

struct DylinkerCommand {
	uint32_t cmd;
	uint32_t cmdsize;
	uint32_t nameOffset;
};

struct UUIDCommand {
	uint32_t cmd;
	uint32_t cmdsize;
	uint8_t uuid[16];
};

struct DyldInfoCommand {
	uint32_t cmd;
	uint32_t cmdsize;
	uint32_t rebaseOff, rebaseSize;
	uint32_t bindOff, bindSize;
	uint32_t weakBindOff, weakBindSize;
	uint32_t lazyBindOff, lazyBindSize;
	uint32_t exportOff, exportSize;
};

struct VersionMinCommand {
	uint32_t cmd;
	uint32_t cmdsize;
	uint32_t version;
	uint32_t sdk;
};

struct SourceVersionCommand {
	uint32_t cmd;
	uint32_t cmdsize;
	uint64_t version;
};

struct EntryPointCommand {
	uint32_t cmd;
	uint32_t cmdsize;
	uint64_t entryoff;
	uint64_t stacksize;
};

struct LinkeditDataCommand {
	uint32_t cmd;
	uint32_t cmdsize;
	uint32_t dataoff;
	uint32_t datasize;
};

struct EncryptionInfoCommand {
	uint32_t cmd;
	uint32_t cmdsize;
	uint32_t cryptoff;
	uint32_t cryptsize;
	uint32_t cryptid;
};

struct NList32 {
	uint32_t nStrx;
	uint8_t nType;
	uint8_t nSect;
	uint16_t nDesc;
	uint32_t nValue;
};

struct RelocInfo {
	int32_t rAddress;
	uint32_t rInfo;

	bool isScattered() const noexcept { return (static_cast<uint32_t>(rAddress) & kRScattered) != 0; }
	uint32_t symNum() const noexcept { return rInfo & 0x00FFFFFFu; }
	bool isPCRel() const noexcept { return (rInfo >> 24) & 1u; }
	uint8_t length() const noexcept { return (rInfo >> 25) & 3u; }
	bool isExtern() const noexcept { return (rInfo >> 27) & 1u; }
	uint8_t type() const noexcept { return (rInfo >> 28) & 0xFu; }

	uint32_t sAddress() const noexcept { return static_cast<uint32_t>(rAddress) & 0x00FFFFFFu; }
	uint8_t sType() const noexcept { return (static_cast<uint32_t>(rAddress) >> 24) & 0xFu; }
	uint8_t sLength() const noexcept { return (static_cast<uint32_t>(rAddress) >> 28) & 0x3u; }
	bool sPCRel() const noexcept { return (static_cast<uint32_t>(rAddress) >> 30) & 1u; }
	uint32_t sValue() const noexcept { return rInfo; }
};

static inline uint32_t readU32(const uint8_t* p) noexcept {
	uint32_t v;
	std::memcpy(&v, p, 4);
	return v;
}
static inline uint16_t readU16(const uint8_t* p) noexcept {
	uint16_t v;
	std::memcpy(&v, p, 2);
	return v;
}
static inline void writeU32(uint8_t* p, uint32_t v) noexcept {
	std::memcpy(p, &v, 4);
}
static inline void writeU16(uint8_t* p, uint16_t v) noexcept {
	std::memcpy(p, &v, 2);
}

static inline void appendULEB(std::vector<uint8_t>& out, uint64_t val) {
	do {
		uint8_t b = static_cast<uint8_t>(val & 0x7Fu);
		val >>= 7;
		if (val != 0)
			b |= 0x80u;
		out.push_back(b);
	} while (val != 0);
}

static inline void appendSLEB(std::vector<uint8_t>& out, int64_t val) {
	bool more = true;
	while (more) {
		uint8_t b = static_cast<uint8_t>(val & 0x7Fu);
		val >>= 7;
		if ((val == 0 && (b & 0x40u) == 0) || (val == -1 && (b & 0x40u) != 0))
			more = false;
		else
			b |= 0x80u;
		out.push_back(b);
	}
}

static inline uint64_t readULEB(const uint8_t*& p, const uint8_t* end) noexcept {
	uint64_t res = 0;
	unsigned shift = 0;
	while (p < end) {
		uint8_t b = *p++;
		res |= static_cast<uint64_t>(b & 0x7Fu) << shift;
		if ((b & 0x80u) == 0)
			break;
		shift += 7;
	}
	return res;
}

static inline uint32_t alignUp(uint32_t v, uint32_t a) noexcept {
	return (a <= 1) ? v : (v + a - 1) & ~(a - 1);
}

static inline uint32_t alignPow2(uint32_t exp) noexcept {
	return (exp >= 31) ? 0x80000000u : (1u << exp);
}

static inline void fixupSegSectName(char dst[16], const char* src) noexcept {
	std::memset(dst, 0, 16);
	std::strncpy(dst, src, 16);
}

// ARM/Thumb-2 branch & movw/movt encoders
static inline bool encodeArmBranch24(uint8_t* loc, uint32_t pcAddr, uint32_t targetAddr, bool targetIsThumb, bool isBL) noexcept {
	uint32_t insn = readU32(loc);
	int64_t disp = static_cast<int64_t>(targetAddr) - static_cast<int64_t>(pcAddr + 8u);
	if (targetIsThumb && isBL) {
		// ARM bl -> Thumb blx (imm): H bit in bit 24
		if (disp < -33554432LL || disp > 33554430LL)
			return false;
		uint32_t imm24 = static_cast<uint32_t>((disp >> 2) & 0x00FFFFFFu);
		uint32_t h = static_cast<uint32_t>((disp >> 1) & 1u);
		insn = 0xFA000000u | (h << 24) | imm24;
		writeU32(loc, insn);
		return true;
	}
	if (disp < -33554432LL || disp > 33554428LL)
		return false;
	uint32_t imm24 = static_cast<uint32_t>((disp >> 2) & 0x00FFFFFFu);
	if (!isBL) {
		insn = (insn & 0xFF000000u) | imm24;
	} else {
		insn = 0xEB000000u | imm24;
	}
	writeU32(loc, insn);
	return true;
}

static inline bool encodeThumbBranch22(uint8_t* loc, uint32_t pcAddr, uint32_t targetAddr, bool targetIsThumb) noexcept {
	uint16_t hw1 = readU16(loc);
	uint16_t hw2 = readU16(loc + 2);
	const bool isBL = (hw2 & 0xD000u) == 0xD000u;
	const bool isBLX = (hw2 & 0xD000u) == 0xC000u;
	const bool isBranchW = (hw2 & 0xD000u) == 0x9000u;

	uint32_t target = targetAddr;
	bool convertToBLX = false;
	bool convertToBL = false;
	if ((isBL || isBLX) && !targetIsThumb) {
		convertToBLX = true;
		// BLX aligns base PC down to 4 bytes
		pcAddr &= ~3u;
		target &= ~3u;
	} else if ((isBL || isBLX) && targetIsThumb) {
		convertToBL = true;
	}

	int64_t disp = static_cast<int64_t>(target) - static_cast<int64_t>(pcAddr + 4u);
	if (disp < -16777216LL || disp > 16777214LL)
		return false;

	uint32_t S = static_cast<uint32_t>((disp >> 24) & 1u);
	uint32_t I1 = static_cast<uint32_t>((disp >> 23) & 1u);
	uint32_t I2 = static_cast<uint32_t>((disp >> 22) & 1u);
	uint32_t J1 = (~I1 ^ S) & 1u;
	uint32_t J2 = (~I2 ^ S) & 1u;
	uint32_t imm10 = static_cast<uint32_t>((disp >> 12) & 0x3FFu);
	uint32_t imm11 = static_cast<uint32_t>((disp >> 1) & 0x7FFu);

	hw1 = static_cast<uint16_t>(0xF000u | (S << 10) | imm10);
	if (convertToBLX) {
		hw2 = static_cast<uint16_t>(0xC000u | (J1 << 13) | (J2 << 11) | (imm11 & 0x7FEu));
	} else if (convertToBL) {
		hw2 = static_cast<uint16_t>(0xD000u | (J1 << 13) | (J2 << 11) | imm11);
	} else if (isBranchW) {
		hw2 = static_cast<uint16_t>(0x9000u | (J1 << 13) | (J2 << 11) | imm11);
	} else {
		hw2 = static_cast<uint16_t>((hw2 & 0xD000u) | (J1 << 13) | (J2 << 11) | imm11);
	}
	writeU16(loc, hw1);
	writeU16(loc + 2, hw2);
	return true;
}

static inline uint16_t decodeThumbMovImm(uint16_t hw1, uint16_t hw2) noexcept {
	uint16_t imm4 = hw1 & 0xFu;
	uint16_t i = (hw1 >> 10) & 1u;
	uint16_t imm3 = (hw2 >> 12) & 0x7u;
	uint16_t imm8 = hw2 & 0xFFu;
	return static_cast<uint16_t>((imm4 << 12) | (i << 11) | (imm3 << 8) | imm8);
}

static inline void encodeThumbMovImm(uint8_t* loc, uint16_t imm16) noexcept {
	uint16_t hw1 = readU16(loc);
	uint16_t hw2 = readU16(loc + 2);
	uint16_t imm4 = (imm16 >> 12) & 0xFu;
	uint16_t i = (imm16 >> 11) & 1u;
	uint16_t imm3 = (imm16 >> 8) & 0x7u;
	uint16_t imm8 = imm16 & 0xFFu;
	hw1 = static_cast<uint16_t>((hw1 & ~0x040Fu) | (i << 10) | imm4);
	hw2 = static_cast<uint16_t>((hw2 & ~0x70FFu) | (imm3 << 12) | imm8);
	writeU16(loc, hw1);
	writeU16(loc + 2, hw2);
}

static inline uint16_t decodeArmMovImm(uint32_t insn) noexcept {
	return static_cast<uint16_t>(((insn >> 4) & 0xF000u) | (insn & 0x0FFFu));
}

static inline void encodeArmMovImm(uint8_t* loc, uint16_t imm16) noexcept {
	uint32_t insn = readU32(loc);
	insn = (insn & ~0x000F0FFFu) | ((static_cast<uint32_t>(imm16) & 0xF000u) << 4) | (static_cast<uint32_t>(imm16) & 0x0FFFu);
	writeU32(loc, insn);
}

} // namespace mo
} // namespace fast

#endif
