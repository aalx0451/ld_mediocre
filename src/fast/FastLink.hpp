#ifndef __FAST_LINK_HPP__
#define __FAST_LINK_HPP__

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "MachO.hpp"
#include "MediocreRuntime.hpp"

class Options;

namespace fast {

// Returns true if the link was completed by the section-based engine.
// Returns false (with no output written) if ld64 fallback should handle it.
bool tryLink(Options& opts, int argc, const char* const argv[], bool printStats);

static constexpr uint32_t kInvalidIdx = UINT32_MAX;
static constexpr uint32_t kNumShards = 128;

enum class FileKind : uint8_t {
	Object,
	Dylib,
	Archive,
	Bitcode,
	Unknown,
};

struct MappedFile {
	const uint8_t* data = nullptr;
	size_t size = 0;
	bool ownedMmap = false;
	std::string path;

	void unmap();
};

struct InputSection {
	uint32_t fileIdx = kInvalidIdx;
	uint32_t sectNum1 = 0; // 1-based section ordinal in input .o
	char segName[17]{};
	char sectName[17]{};
	uint32_t origAddr = 0;
	uint32_t size = 0;
	uint32_t fileOffset = 0;
	uint16_t alignExp = 0;
	uint8_t isDebug : 1 = 0;
	uint8_t isZeroFill : 1 = 0;
	uint8_t isCString : 1 = 0;
	uint8_t isLiteral : 1 = 0;
	uint8_t isCompactUnwind : 1 = 0;
	uint8_t isTextSect : 1 = 0;
	uint8_t live : 1 = 1;
	uint8_t segKind : 2 = 2; // 0=__TEXT, 1=__DATA, 2=other
	uint32_t flags = 0;
	uint32_t relocOffset = 0;
	uint32_t nRelocs = 0;
	uint32_t subRelocBase = kInvalidIdx; // set only when split by -dead_strip
	uint32_t reserved1 = 0;
	uint32_t reserved2 = 0;
	uint32_t outSectIdx = kInvalidIdx;
	uint32_t outOffset = 0;   // offset inside merged output section
	uint32_t outAddr = 0;     // final vmaddr of start of this input section
};

// A flat symbol record (24-32 B, zero virtuals).
enum SymKind : uint8_t {
	SymUndef = 0,
	SymDefined = 1,
	SymTentative = 2,
	SymAbsolute = 3,
	SymDylib = 4,
};

struct ObjSym {
	std::string_view name;
	uint32_t globalSymIdx = kInvalidIdx;
	uint32_t sectNum1 = 0; // 1-based local section index
	uint32_t value = 0;    // orig vmaddr for N_SECT, size for tentative, abs value for N_ABS
	uint16_t desc = 0;
	uint8_t nType = 0;
	bool isExtern = false;
	bool isWeakDef = false;
	bool isWeakRef = false;
	bool isPrivateExtern = false;
	bool isThumb = false;
	bool isAltEntry = false;
	bool isNoDeadStrip = false;
	std::string_view indrTarget; // for N_INDR alias symbols
};

struct ObjFile {
	MappedFile map;
	std::string displayPath;
	uint32_t ordinal = 0;
	uint32_t headerFlags = 0;
	uint32_t globalSectBase = 0;
	uint32_t sectCount = 0;
	uint32_t localSymCount = 0;
	uint32_t extDefSymStart = 0;
	uint32_t extDefSymCount = 0;
	uint32_t undefSymStart = 0;
	uint32_t undefSymCount = 0;
	uint32_t indirectSymOff = 0;
	uint32_t indirectSymCount = 0;
	const uint8_t* strTab = nullptr;
	uint32_t strSize = 0;
	std::vector<ObjSym> syms;
	// Maps original 0-based section index -> {firstSubSectIdx, count} when split for -dead_strip.
	std::vector<std::pair<uint32_t, uint32_t>> origSectMap;
	bool isBitcode = false;
	bool fromArchive = false;
	bool hasCompactUnwind = false;
	bool hasObjC = false;
	uint32_t objcImageInfo = 0;
	bool hasObjCImageInfo = false;
	std::vector<uint32_t> dataInCodeOffs; // optional offset/len/kind preserved
	uint32_t diceOff = 0;
	uint32_t diceSize = 0;
};

struct DylibExport {
	std::string_view name;
	uint32_t flags = 0;
	bool isWeakDef = false;
	bool isReexport = false;
	bool isThumb = false;
	uint32_t resolverOffset = 0;
};

struct DylibFile {
	MappedFile map;
	std::string installName;
	uint32_t currentVersion = 0;
	uint32_t compatVersion = 0;
	uint32_t dylibOrdinal = 0; // 1-based ordinal in output LC_LOAD_DYLIB
	bool forcedWeak = false;
	bool isReexported = false;
	bool isReferenced = false;
	bool isUpward = false;
	uint32_t umbrellaDylibIdx = kInvalidIdx; // if re-exported by a parent dylib
	const uint8_t* exportTrieStart = nullptr;
	uint32_t exportTrieSize = 0;
	std::vector<std::string_view> reexportPaths;
	std::vector<DylibExport> exports; // only used as fallback for old dylibs without LC_DYLD_INFO
};

struct ArchiveMemberRef {
	uint32_t nameStrOff;
	uint32_t memberOff;
};

struct ArchiveFile {
	MappedFile map;
	std::vector<ArchiveMemberRef> symdef;
	std::vector<uint32_t> pulledMemberOffsets;
	std::string path;
};

struct GlobalSym {
	std::string_view name;
	uint32_t fileIdx = kInvalidIdx; // ObjFile idx (for Defined/Tentative/Abs) or DylibFile idx (for Dylib)
	uint32_t sectIdx = kInvalidIdx; // global InputSection idx
	uint32_t value = 0;             // offset from InputSection start (or tentative size, or abs value)
	uint32_t outSymIdx = kInvalidIdx;
	uint32_t stubIdx = kInvalidIdx;
	uint32_t nlpIdx = kInvalidIdx;
	uint32_t lazyIdx = kInvalidIdx;
	SymKind kind = SymUndef;
	bool isWeakDef = false;
	bool isWeakImport = false;
	bool isPrivateExtern = false;
	bool isThumb = false;
	bool overridesDylibWeak = false;
	bool isReferenced = false;
	bool isFromObj = false;
	bool live = false;
};

struct OutputSection {
	std::string segName;
	std::string sectName;
	uint32_t flags = 0;
	uint32_t alignExp = 0;
	uint32_t vmAddr = 0;
	uint32_t fileOff = 0;
	uint32_t size = 0;
	uint32_t reserved1 = 0;
	uint32_t reserved2 = 0;
	uint32_t segIdx = 0; // index into OutputSegment
	std::vector<uint32_t> inputSects;
	bool isZeroFill = false;
	bool isSynthetic = false;
};

struct OutputSegment {
	std::string name;
	uint32_t vmAddr = 0;
	uint32_t vmSize = 0;
	uint32_t fileOff = 0;
	uint32_t fileSize = 0;
	uint32_t maxProt = 0;
	uint32_t initProt = 0;
	uint32_t firstSect = 0;
	uint32_t sectCount = 0;
};

struct StubEntry {
	uint32_t globalSymIdx = kInvalidIdx;
	uint32_t stubAddr = 0;
	uint32_t lazyPtrAddr = 0;
	uint32_t helperAddr = 0;
	uint32_t lazyInfoOff = 0;
	bool isWeakDef = false;
	bool isWeakImport = false;
};

struct NlpEntry {
	uint32_t globalSymIdx = kInvalidIdx;
	uint32_t nlpAddr = 0;
	bool isBinder = false;
	bool isWeakImport = false;
};

struct IslandEntry {
	uint32_t targetAddr = 0;
	bool targetIsThumb = false;
	bool callerIsThumb = false;
	uint32_t islandAddr = 0;
};

struct SymShard {
	std::mutex mu;
	mediocre::FlatMap<std::string_view, uint32_t, mediocre::StringViewHash, mediocre::StringViewEq> map;
};

struct Context {
	Options* opts = nullptr;
	bool isExe = false;
	bool isDylib = false;
	bool isReloc = false;
	bool deadStrip = false;
	bool pie = false;
	bool noUUID = false;
	bool printStats = false;
	uint32_t minOS = 0x00060000u;
	uint32_t sdkVersion = 0x00060100u;
	std::string entryName = "_main";
	std::string installName;
	std::string outputPath;
	std::string fallbackReason;

	std::vector<ObjFile> objs;
	std::vector<InputSection> sects;
	std::vector<mo::RelocInfo> subRelocs; // sliced relocs for -dead_strip subsections
	std::vector<DylibFile> dylibs;
	std::vector<ArchiveFile> archives;
	std::vector<std::unique_ptr<MappedFile>> ownedMaps;
	std::vector<void*> ownedMallocs;

	~Context() {
		for (void* p : ownedMallocs)
			std::free(p);
		for (auto& d : dylibs) d.map.unmap();
		for (auto& a : archives) a.map.unmap();
		for (auto& m : ownedMaps) m->unmap();
	}

	// Sharded concurrent symbol table
	SymShard shards[kNumShards];
	std::mutex symsMu;
	std::atomic<uint32_t> nextSymIdx{0};
	uint32_t preallocSyms = 0;
	std::vector<GlobalSym> gsyms;
	// Cached entry/helper symbols
	uint32_t dyldStubBinderIdx = kInvalidIdx;
	uint32_t entrySymIdx = kInvalidIdx;

	// Output layout
	std::vector<OutputSegment> outSegs;
	std::vector<OutputSection> outSects;
	uint32_t textSegIdx = kInvalidIdx;
	uint32_t dataSegIdx = kInvalidIdx;
	uint32_t linkeditSegIdx = kInvalidIdx;
	uint32_t textBaseAddr = 0x4000u;
	uint32_t imageBaseAddr = 0x4000u;
	uint32_t dyldPrivateAddr = 0;
	uint32_t stubHelperHdrAddr = 0;
	uint32_t stubSectIdx = kInvalidIdx;
	uint32_t stubHelperSectIdx = kInvalidIdx;
	uint32_t laPtrSectIdx = kInvalidIdx;
	uint32_t nlPtrSectIdx = kInvalidIdx;
	uint32_t dataSectIdx = kInvalidIdx;
	uint32_t islandSectIdx = kInvalidIdx;

	std::vector<StubEntry> stubs;
	std::vector<NlpEntry> nlps;
	std::vector<IslandEntry> islands;
	std::vector<uint32_t> funcStarts;

	// Dylib ordinals (1-based)
	std::vector<uint32_t> usedDylibs;

	// ObjC metadata
	bool hasObjC = false;
	uint32_t objcImageInfoFlags = 0;
	bool hasCompactUnwind = false;

	// Dynamic string pool backing owned synthetic names
	std::vector<std::string> ownedStrings;

	// Helper methods
	bool fail(const char* reason) {
		if (fallbackReason.empty())
			fallbackReason = reason;
		return false;
	}
	uint32_t internGlobalSym(std::string_view name);
	uint32_t findGlobalSym(std::string_view name) const noexcept;
	bool resolveInputAddr(const ObjFile& obj, uint32_t sectNum1, uint32_t addr,
	                      uint32_t& outSectIdx, uint32_t& outOff) const noexcept;
	const mo::RelocInfo* relocsOf(const InputSection& is) const noexcept {
		if (is.subRelocBase != kInvalidIdx)
			return subRelocs.data() + is.subRelocBase;
		return reinterpret_cast<const mo::RelocInfo*>(objs[is.fileIdx].map.data + is.relocOffset);
	}
	uint32_t mapSymSect(const ObjFile& obj, uint32_t sectNum1, uint32_t origVal, uint32_t& outOff) const noexcept;
};

// Stage functions
bool parseAllInputs(Context& ctx);
bool lookupDylibExport(const DylibFile& dl, std::string_view name, uint32_t& outFlags) noexcept;
bool parseObjectBuffer(Context& ctx, const uint8_t* data, size_t size, const std::string& path,
                       uint32_t ordinal, bool fromArchive, uint32_t& outObjIdx);
bool resolveSymbols(Context& ctx);
bool runDeadStrip(Context& ctx);
bool writeOutput(Context& ctx);
bool runFastLTO(Context& ctx);

} // namespace fast

#endif
