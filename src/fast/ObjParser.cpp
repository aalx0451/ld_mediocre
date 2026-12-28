#include "FastLink.hpp"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>

#include "Options.h"

namespace fast {

void MappedFile::unmap() {
	if (ownedMmap && data && size > 0)
		::munmap(const_cast<uint8_t*>(data), size);
	data = nullptr;
	size = 0;
	ownedMmap = false;
}

static bool mmapReadOnly(const std::string& path, MappedFile& out) {
	int fd = ::open(path.c_str(), O_RDONLY);
	if (fd < 0)
		return false;
	struct stat st;
	if (::fstat(fd, &st) != 0 || st.st_size <= 0) {
		::close(fd);
		return false;
	}
	void* p = ::mmap(nullptr, static_cast<size_t>(st.st_size), PROT_READ, MAP_PRIVATE, fd, 0);
	::close(fd);
	if (p == MAP_FAILED)
		return false;
	out.data = static_cast<const uint8_t*>(p);
	out.size = static_cast<size_t>(st.st_size);
	out.ownedMmap = true;
	out.path = path;
	return true;
}

static inline uint32_t readBE32(const uint8_t* p) noexcept {
	return (static_cast<uint32_t>(p[0]) << 24) |
	       (static_cast<uint32_t>(p[1]) << 16) |
	       (static_cast<uint32_t>(p[2]) << 8) |
	       static_cast<uint32_t>(p[3]);
}

static bool selectArmv7Slice(const uint8_t*& data, size_t& size) noexcept {
	if (size < 8)
		return false;
	if (mo::readU32(data) == mo::kMHMagic)
		return true;
	if (readBE32(data) != 0xCAFEBABEu)
		return false;
	uint32_t nfat = readBE32(data + 4);
	if (nfat == 0 || 8 + static_cast<size_t>(nfat) * 20 > size)
		return false;
	int bestIdx = -1;
	uint32_t bestOff = 0, bestSz = 0;
	for (uint32_t i = 0; i < nfat; ++i) {
		const uint8_t* fp = data + 8 + i * 20;
		uint32_t cpu = readBE32(fp);
		uint32_t sub = readBE32(fp + 4) & 0x00FFFFFFu;
		uint32_t off = readBE32(fp + 8);
		uint32_t sz = readBE32(fp + 12);
		if (cpu != mo::kCPUTypeARM || off + sz > size)
			continue;
		if (sub == mo::kCPUSubTypeARMv7) {
			data += off;
			size = sz;
			return true;
		}
		if (sub == mo::kCPUSubTypeARMAll && bestIdx < 0) {
			bestIdx = static_cast<int>(i);
			bestOff = off;
			bestSz = sz;
		}
	}
	if (bestIdx >= 0) {
		data += bestOff;
		size = bestSz;
		return true;
	}
	return false;
}

static bool isBitcodeBuffer(const uint8_t* data, size_t size) noexcept {
	if (size >= 4) {
		if (mo::readU32(data) == 0x0B17C0DEu)
			return true;
		if (data[0] == 'B' && data[1] == 'C' && data[2] == 0xC0 && data[3] == 0xDE)
			return true;
	}
	return false;
}

bool lookupDylibExport(const DylibFile& dl, std::string_view name, uint32_t& outFlags) noexcept {
	if (dl.exportTrieStart && dl.exportTrieSize > 0) {
		const uint8_t* start = dl.exportTrieStart;
		const uint8_t* end = start + dl.exportTrieSize;
		const uint8_t* p = start;
		size_t pos = 0;
		while (p < end) {
			uint64_t termSize = mo::readULEB(p, end);
			if (pos == name.size()) {
				if (termSize == 0 || p + termSize > end)
					return false;
				const uint8_t* tp = p;
				outFlags = static_cast<uint32_t>(mo::readULEB(tp, p + termSize));
				return true;
			}
			p += termSize;
			if (p >= end)
				return false;
			uint8_t childCount = *p++;
			bool matched = false;
			for (uint8_t i = 0; i < childCount && p < end; ++i) {
				const uint8_t* edgeStart = p;
				while (p < end && *p != '\0')
					++p;
				size_t edgeLen = static_cast<size_t>(p - edgeStart);
				if (p >= end)
					return false;
				++p; // skip NUL
				uint64_t childOff = mo::readULEB(p, end);
				if (edgeLen > 0 && pos + edgeLen <= name.size() &&
				    std::memcmp(edgeStart, name.data() + pos, edgeLen) == 0) {
					if (childOff == 0 || start + childOff >= end)
						return false;
					pos += edgeLen;
					p = start + childOff;
					matched = true;
					break;
				}
			}
			if (!matched)
				return false;
		}
		return false;
	}
	// Fallback for legacy dylibs without LC_DYLD_INFO export trie.
	for (const auto& exp : dl.exports) {
		if (exp.name == name) {
			outFlags = exp.flags;
			return true;
		}
	}
	return false;
}

static bool parseSingleObject(const uint8_t* data, size_t size, const std::string& path,
                              uint32_t ordinal, bool fromArchive,
                              ObjFile& obj, std::vector<InputSection>& localSects,
                              std::string& errReason) {
	if (size < sizeof(mo::MachHeader)) {
		errReason = "object too small";
		return false;
	}
	const auto* mh = reinterpret_cast<const mo::MachHeader*>(data);
	if (mh->magic != mo::kMHMagic || mh->cputype != mo::kCPUTypeARM || mh->filetype != mo::kMHObject) {
		errReason = "not armv7 MH_OBJECT";
		return false;
	}
	if (mh->cpusubtype != mo::kCPUSubTypeARMv7 && mh->cpusubtype != mo::kCPUSubTypeARMAll) {
		errReason = "unsupported arm cpusubtype";
		return false;
	}

	obj.displayPath = path;
	obj.ordinal = ordinal;
	obj.headerFlags = mh->flags;
	obj.fromArchive = fromArchive;

	const uint8_t* cmdPtr = data + sizeof(mo::MachHeader);
	const uint8_t* cmdEnd = cmdPtr + mh->sizeofcmds;
	if (cmdEnd > data + size) {
		errReason = "truncated load commands";
		return false;
	}

	const mo::SymtabCommand* symCmd = nullptr;
	const mo::DysymtabCommand* dysymCmd = nullptr;

	for (uint32_t ci = 0; ci < mh->ncmds; ++ci) {
		if (cmdPtr + sizeof(mo::LoadCommand) > cmdEnd) {
			errReason = "truncated load command";
			return false;
		}
		const auto* lc = reinterpret_cast<const mo::LoadCommand*>(cmdPtr);
		if (lc->cmdsize < sizeof(mo::LoadCommand) || cmdPtr + lc->cmdsize > cmdEnd) {
			errReason = "invalid load command size";
			return false;
		}
		switch (lc->cmd) {
			case mo::kLCSegment: {
				const auto* seg = reinterpret_cast<const mo::SegmentCommand*>(cmdPtr);
				const auto* sPtr = reinterpret_cast<const mo::Section32*>(cmdPtr + sizeof(mo::SegmentCommand));
				for (uint32_t si = 0; si < seg->nsects; ++si) {
					const auto& s = sPtr[si];
					InputSection is;
					is.sectNum1 = static_cast<uint32_t>(localSects.size()) + 1u;
					std::memcpy(is.segName, s.segname, 16);
					std::memcpy(is.sectName, s.sectname, 16);
					is.origAddr = s.addr;
					is.size = s.size;
					is.fileOffset = s.offset;
					is.alignExp = static_cast<uint16_t>(s.align);
					is.flags = s.flags;
					is.relocOffset = s.reloff;
					is.nRelocs = s.nreloc;
					is.reserved1 = s.reserved1;
					is.reserved2 = s.reserved2;
					const uint32_t stype = s.flags & mo::kSectionTypeMask;
					is.isZeroFill = (stype == mo::kSZeroFill) ? 1 : 0;
					is.isCString = (stype == mo::kSCStringLiterals) ? 1 : 0;
					is.isLiteral = (stype == mo::kS4ByteLiterals || stype == mo::kS8ByteLiterals ||
					                stype == mo::kS16ByteLiterals || stype == mo::kSLiteralPointers) ? 1 : 0;
					if (std::strcmp(is.segName, "__TEXT") == 0) {
						is.segKind = 0;
						is.isTextSect = (std::strcmp(is.sectName, "__text") == 0) ? 1 : 0;
					} else if (std::strcmp(is.segName, "__DATA") == 0) {
						is.segKind = 1;
					} else {
						is.segKind = 2;
					}
					if (std::strcmp(is.segName, "__LD") == 0 && std::strcmp(is.sectName, "__compact_unwind") == 0) {
						is.isCompactUnwind = 1;
						obj.hasCompactUnwind = true;
						is.live = 0;
					} else if (std::strcmp(is.segName, "__DWARF") == 0 || (s.flags & mo::kSAttrDebug) != 0) {
						is.isDebug = 1;
						is.live = 0;
					} else if (std::strcmp(is.segName, "__LLVM") == 0 && std::strcmp(is.sectName, "__bitcode") == 0) {
						obj.isBitcode = true;
					} else if (std::strcmp(is.segName, "__DATA") == 0 &&
					           std::strcmp(is.sectName, "__objc_imageinfo") == 0 &&
					           s.size >= 8 && s.offset + 8 <= size) {
						obj.hasObjC = true;
						obj.hasObjCImageInfo = true;
						obj.objcImageInfo = mo::readU32(data + s.offset + 4);
					} else if (std::strncmp(is.sectName, "__objc_", 7) == 0) {
						obj.hasObjC = true;
					}
					localSects.push_back(is);
				}
				break;
			}
			case mo::kLCSymtab:
				symCmd = reinterpret_cast<const mo::SymtabCommand*>(cmdPtr);
				break;
			case mo::kLCDysymtab:
				dysymCmd = reinterpret_cast<const mo::DysymtabCommand*>(cmdPtr);
				break;
			case mo::kLCDataInCode: {
				const auto* dc = reinterpret_cast<const mo::LinkeditDataCommand*>(cmdPtr);
				obj.diceOff = dc->dataoff;
				obj.diceSize = dc->datasize;
				break;
			}
			default:
				break;
		}
		cmdPtr += lc->cmdsize;
	}

	if (!symCmd || symCmd->stroff + symCmd->strsize > size ||
	    symCmd->symoff + symCmd->nsyms * sizeof(mo::NList32) > size) {
		errReason = "missing or truncated symbol/string table";
		return false;
	}
	obj.strTab = data + symCmd->stroff;
	obj.strSize = symCmd->strsize;
	if (dysymCmd) {
		obj.localSymCount = dysymCmd->nlocalsym;
		obj.extDefSymStart = dysymCmd->iextdefsym;
		obj.extDefSymCount = dysymCmd->nextdefsym;
		obj.undefSymStart = dysymCmd->iundefsym;
		obj.undefSymCount = dysymCmd->nundefsym;
		obj.indirectSymOff = dysymCmd->indirectsymoff;
		obj.indirectSymCount = dysymCmd->nindirectsyms;
	}

	const auto* nlists = reinterpret_cast<const mo::NList32*>(data + symCmd->symoff);
	obj.syms.resize(symCmd->nsyms);
	for (uint32_t i = 0; i < symCmd->nsyms; ++i) {
		const auto& nl = nlists[i];
		ObjSym& s = obj.syms[i];
		s.nType = nl.nType;
		s.desc = nl.nDesc;
		s.value = nl.nValue;
		if ((nl.nType & mo::kNStab) != 0)
			continue;
		if (nl.nStrx < symCmd->strsize) {
			const char* nm = reinterpret_cast<const char*>(obj.strTab + nl.nStrx);
			s.name = std::string_view(nm, strnlen(nm, symCmd->strsize - nl.nStrx));
		}
		s.sectNum1 = nl.nSect;
		s.isExtern = (nl.nType & mo::kNExt) != 0;
		s.isPrivateExtern = (nl.nType & mo::kNPext) != 0;
		s.isWeakDef = (nl.nDesc & mo::kNWeakDef) != 0;
		s.isWeakRef = (nl.nDesc & mo::kNWeakRef) != 0;
		s.isThumb = (nl.nDesc & mo::kNThumbDef) != 0;
		s.isAltEntry = (nl.nDesc & mo::kNAltEntry) != 0;
		s.isNoDeadStrip = (nl.nDesc & mo::kNNoDeadStrip) != 0;
		if ((nl.nType & mo::kNType) == mo::kNIndr) {
			if (nl.nValue < symCmd->strsize) {
				const char* tn = reinterpret_cast<const char*>(obj.strTab + nl.nValue);
				s.indrTarget = std::string_view(tn, strnlen(tn, symCmd->strsize - nl.nValue));
			} else {
				errReason = "invalid N_INDR target";
				return false;
			}
		}
	}

	for (const auto& is : localSects) {
		if (is.isDebug || is.isCompactUnwind || is.nRelocs == 0)
			continue;
		if (is.relocOffset + static_cast<size_t>(is.nRelocs) * sizeof(mo::RelocInfo) > size) {
			errReason = "truncated relocations";
			return false;
		}
		const auto* rels = reinterpret_cast<const mo::RelocInfo*>(data + is.relocOffset);
		for (uint32_t r = 0; r < is.nRelocs; ++r) {
			const auto& ri = rels[r];
			const uint8_t rt = ri.isScattered() ? ri.sType() : ri.type();
			switch (rt) {
				case mo::kArmRelocVanilla:
				case mo::kArmRelocPair:
				case mo::kArmRelocSectDiff:
				case mo::kArmRelocLocalSectDiff:
				case mo::kArmRelocBR24:
				case mo::kArmThumbRelocBR22:
				case mo::kArmThumb32BitBranch:
				case mo::kArmRelocHalf:
				case mo::kArmRelocHalfSectDiff:
					break;
				default:
					errReason = "unsupported arm relocation type";
					return false;
			}
		}
	}

	obj.sectCount = static_cast<uint32_t>(localSects.size());
	return true;
}

static bool parseDylibFile(const std::string& path, DylibFile& dl, std::vector<std::string>& exportNames,
                           std::vector<uint32_t>& exportFlags, std::vector<std::string>& reexpPaths,
                           bool forcedWeak, std::string& errReason) {
	if (!mmapReadOnly(path, dl.map)) {
		errReason = "cannot mmap dylib";
		return false;
	}
	const uint8_t* data = dl.map.data;
	size_t size = dl.map.size;
	if (!selectArmv7Slice(data, size)) {
		errReason = "no armv7 slice in dylib";
		return false;
	}
	if (size < sizeof(mo::MachHeader)) {
		errReason = "dylib too small";
		return false;
	}
	const auto* mh = reinterpret_cast<const mo::MachHeader*>(data);
	if (mh->magic != mo::kMHMagic || mh->cputype != mo::kCPUTypeARM || mh->filetype != mo::kMHDylib) {
		errReason = "not armv7 MH_DYLIB";
		return false;
	}
	dl.forcedWeak = forcedWeak;
	const uint8_t* cmdPtr = data + sizeof(mo::MachHeader);
	const uint8_t* cmdEnd = cmdPtr + mh->sizeofcmds;
	if (cmdEnd > data + size) {
		errReason = "truncated dylib load cmds";
		return false;
	}
	const mo::DyldInfoCommand* dyldInfo = nullptr;
	const mo::SymtabCommand* symCmd = nullptr;
	const mo::DysymtabCommand* dysymCmd = nullptr;

	for (uint32_t ci = 0; ci < mh->ncmds; ++ci) {
		const auto* lc = reinterpret_cast<const mo::LoadCommand*>(cmdPtr);
		if (lc->cmdsize < sizeof(mo::LoadCommand) || cmdPtr + lc->cmdsize > cmdEnd)
			break;
		switch (lc->cmd) {
			case mo::kLCIdDylib: {
				const auto* dc = reinterpret_cast<const mo::DylibCommand*>(cmdPtr);
				if (dc->nameOffset < lc->cmdsize)
					dl.installName = reinterpret_cast<const char*>(cmdPtr + dc->nameOffset);
				dl.currentVersion = dc->currentVersion;
				dl.compatVersion = dc->compatibilityVersion;
				break;
			}
			case mo::kLCReexportDylib: {
				const auto* dc = reinterpret_cast<const mo::DylibCommand*>(cmdPtr);
				if (dc->nameOffset < lc->cmdsize)
					reexpPaths.emplace_back(reinterpret_cast<const char*>(cmdPtr + dc->nameOffset));
				break;
			}
			case mo::kLCDyldInfo:
			case mo::kLCDyldInfoOnly:
				dyldInfo = reinterpret_cast<const mo::DyldInfoCommand*>(cmdPtr);
				break;
			case mo::kLCSymtab:
				symCmd = reinterpret_cast<const mo::SymtabCommand*>(cmdPtr);
				break;
			case mo::kLCDysymtab:
				dysymCmd = reinterpret_cast<const mo::DysymtabCommand*>(cmdPtr);
				break;
			default:
				break;
		}
		cmdPtr += lc->cmdsize;
	}

	if (dl.installName.empty())
		dl.installName = path;

	if (dyldInfo && dyldInfo->exportSize > 0 && dyldInfo->exportOff + dyldInfo->exportSize <= size) {
		dl.exportTrieStart = data + dyldInfo->exportOff;
		dl.exportTrieSize = dyldInfo->exportSize;
	} else if (symCmd && dysymCmd && symCmd->symoff + symCmd->nsyms * sizeof(mo::NList32) <= size &&
	           symCmd->stroff + symCmd->strsize <= size) {
		const auto* nlists = reinterpret_cast<const mo::NList32*>(data + symCmd->symoff);
		const uint8_t* strTab = data + symCmd->stroff;
		const uint32_t end = std::min(symCmd->nsyms, dysymCmd->iextdefsym + dysymCmd->nextdefsym);
		exportNames.reserve(dysymCmd->nextdefsym);
		exportFlags.reserve(dysymCmd->nextdefsym);
		for (uint32_t i = dysymCmd->iextdefsym; i < end; ++i) {
			const auto& nl = nlists[i];
			if ((nl.nType & mo::kNStab) != 0 || (nl.nType & mo::kNExt) == 0)
				continue;
			if (nl.nStrx < symCmd->strsize) {
				exportNames.emplace_back(reinterpret_cast<const char*>(strTab + nl.nStrx));
				uint32_t f = 0;
				if (nl.nDesc & mo::kNWeakDef)
					f |= mo::kExportFlagsWeakDef;
				exportFlags.push_back(f);
			}
		}
	}
	return true;
}

static bool parseArchiveFile(const std::string& path, ArchiveFile& ar, std::string& errReason) {
	if (!mmapReadOnly(path, ar.map)) {
		errReason = "cannot mmap archive";
		return false;
	}
	ar.path = path;
	const uint8_t* data = ar.map.data;
	size_t size = ar.map.size;
	if (size < 8 || std::memcmp(data, "!<arch>\n", 8) != 0) {
		errReason = "not ar archive";
		return false;
	}
	size_t off = 8;
	if (off + 60 > size)
		return true;
	const char* hdr = reinterpret_cast<const char*>(data + off);
	char nameBuf[17]{};
	std::memcpy(nameBuf, hdr, 16);
	char sizeBuf[11]{};
	std::memcpy(sizeBuf, hdr + 48, 10);
	size_t memberSize = static_cast<size_t>(std::strtoull(sizeBuf, nullptr, 10));
	size_t bodyOff = off + 60;
	std::string mname(nameBuf);
	while (!mname.empty() && mname.back() == ' ')
		mname.pop_back();
	if (std::strncmp(nameBuf, "#1/", 3) == 0) {
		size_t extLen = static_cast<size_t>(std::strtoull(nameBuf + 3, nullptr, 10));
		if (bodyOff + extLen <= size && extLen <= memberSize) {
			mname.assign(reinterpret_cast<const char*>(data + bodyOff),
			             strnlen(reinterpret_cast<const char*>(data + bodyOff), extLen));
			bodyOff += extLen;
			memberSize -= extLen;
		}
	}
	if ((mname == "__.SYMDEF" || mname == "__.SYMDEF SORTED") && bodyOff + 8 <= size) {
		uint32_t ranSize = mo::readU32(data + bodyOff);
		size_t ranCount = ranSize / 8;
		const uint8_t* ranBase = data + bodyOff + 4;
		if (bodyOff + 4 + ranSize + 4 <= size) {
			uint32_t strSize = mo::readU32(ranBase + ranSize);
			const char* strBase = reinterpret_cast<const char*>(ranBase + ranSize + 4);
			if (reinterpret_cast<const uint8_t*>(strBase) + strSize <= data + size) {
				ar.symdef.reserve(ranCount);
				for (size_t i = 0; i < ranCount; ++i) {
					uint32_t strOff = mo::readU32(ranBase + i * 8);
					uint32_t memOff = mo::readU32(ranBase + i * 8 + 4);
					if (strOff < strSize && memOff < size)
						ar.symdef.push_back({strOff, memOff});
				}
			}
		}
	}
	return true;
}

bool parseObjectBuffer(Context& ctx, const uint8_t* data, size_t size, const std::string& path,
                       uint32_t ordinal, bool fromArchive, uint32_t& outObjIdx) {
	ObjFile obj;
	std::vector<InputSection> localSects;
	std::string err;
	if (!parseSingleObject(data, size, path, ordinal, fromArchive, obj, localSects, err))
		return ctx.fail(err.c_str());
	obj.map.data = data;
	obj.map.size = size;
	obj.map.ownedMmap = false;
	obj.map.path = path;
	outObjIdx = static_cast<uint32_t>(ctx.objs.size());
	obj.globalSectBase = static_cast<uint32_t>(ctx.sects.size());
	for (auto& is : localSects) {
		is.fileIdx = outObjIdx;
		ctx.sects.push_back(is);
	}
	if (obj.hasObjC) {
		ctx.hasObjC = true;
		if (obj.hasObjCImageInfo)
			ctx.objcImageInfoFlags |= obj.objcImageInfo;
	}
	if (obj.hasCompactUnwind)
		ctx.hasCompactUnwind = true;
	ctx.objs.push_back(std::move(obj));
	return true;
}

bool parseAllInputs(Context& ctx) {
	const auto& files = ctx.opts->getInputFiles();
	if (files.empty())
		return ctx.fail("no input files");

	struct Slot {
		FileKind kind = FileKind::Unknown;
		MappedFile map;
		ObjFile obj;
		std::vector<InputSection> sects;
		DylibFile dylib;
		std::vector<std::string> exportNames;
		std::vector<uint32_t> exportFlags;
		std::vector<std::string> reexpPaths;
		ArchiveFile archive;
		std::string err;
		bool ok = true;
	};
	std::vector<Slot> slots(files.size());

	mediocre::parallelFor(files.size(), [&](size_t i) {
		const auto& fi = files[i];
		Slot& sl = slots[i];
		std::string path = fi.path ? fi.path : "";
		if (path.empty()) {
			sl.ok = false;
			sl.err = "empty input path";
			return;
		}
		if (!mmapReadOnly(path, sl.map)) {
			sl.ok = false;
			sl.err = "cannot mmap input file";
			return;
		}
		const uint8_t* data = sl.map.data;
		size_t size = sl.map.size;
		if (isBitcodeBuffer(data, size)) {
			sl.kind = FileKind::Bitcode;
			return;
		}
		if (size >= 8 && std::memcmp(data, "!<arch>\n", 8) == 0) {
			sl.kind = FileKind::Archive;
			sl.map.unmap();
			sl.ok = parseArchiveFile(path, sl.archive, sl.err);
			return;
		}
		if (size < sizeof(mo::MachHeader)) {
			sl.ok = false;
			sl.err = "unknown small file";
			return;
		}
		const uint8_t* sliceData = data;
		size_t sliceSize = size;
		if (!selectArmv7Slice(sliceData, sliceSize)) {
			sl.ok = false;
			sl.err = "not armv7 macho or fat slice";
			return;
		}
		const auto* mh = reinterpret_cast<const mo::MachHeader*>(sliceData);
		if (mh->filetype == mo::kMHObject) {
			sl.kind = FileKind::Object;
			sl.ok = parseSingleObject(sliceData, sliceSize, path, static_cast<uint32_t>(i), false, sl.obj, sl.sects, sl.err);
			if (sl.ok) {
				sl.obj.map.data = sliceData;
				sl.obj.map.size = sliceSize;
				sl.obj.map.ownedMmap = false;
			}
		} else if (mh->filetype == mo::kMHDylib) {
			sl.kind = FileKind::Dylib;
			sl.map.unmap();
			sl.ok = parseDylibFile(path, sl.dylib, sl.exportNames, sl.exportFlags, sl.reexpPaths,
			                       fi.options.fWeakImport, sl.err);
		} else {
			sl.ok = false;
			sl.err = "unsupported macho filetype";
		}
	});

	for (auto& sl : slots) {
		if (!sl.ok) {
			for (auto& s : slots) {
				s.map.unmap();
				s.dylib.map.unmap();
				s.archive.map.unmap();
			}
			return ctx.fail(sl.err.c_str());
		}
	}

	for (auto& sl : slots) {
		if (sl.kind == FileKind::Object) {
			auto mapOwner = std::make_unique<MappedFile>(std::move(sl.map));
			uint32_t objIdx = static_cast<uint32_t>(ctx.objs.size());
			sl.obj.globalSectBase = static_cast<uint32_t>(ctx.sects.size());
			for (auto& is : sl.sects) {
				is.fileIdx = objIdx;
				ctx.sects.push_back(is);
			}
			if (sl.obj.hasObjC) {
				ctx.hasObjC = true;
				if (sl.obj.hasObjCImageInfo)
					ctx.objcImageInfoFlags |= sl.obj.objcImageInfo;
			}
			if (sl.obj.hasCompactUnwind)
				ctx.hasCompactUnwind = true;
			ctx.objs.push_back(std::move(sl.obj));
			ctx.ownedMaps.push_back(std::move(mapOwner));
		} else if (sl.kind == FileKind::Dylib) {
			sl.dylib.exports.reserve(sl.exportNames.size());
			for (size_t k = 0; k < sl.exportNames.size(); ++k) {
				ctx.ownedStrings.push_back(std::move(sl.exportNames[k]));
				DylibExport de;
				de.name = ctx.ownedStrings.back();
				de.flags = sl.exportFlags[k];
				de.isWeakDef = (de.flags & mo::kExportFlagsWeakDef) != 0;
				de.isReexport = (de.flags & mo::kExportFlagsReexport) != 0;
				sl.dylib.exports.push_back(de);
			}
			for (auto& rp : sl.reexpPaths) {
				ctx.ownedStrings.push_back(std::move(rp));
				sl.dylib.reexportPaths.push_back(ctx.ownedStrings.back());
			}
			ctx.dylibs.push_back(std::move(sl.dylib));
		} else if (sl.kind == FileKind::Archive) {
			ctx.archives.push_back(std::move(sl.archive));
		} else if (sl.kind == FileKind::Bitcode) {
			auto mapOwner = std::make_unique<MappedFile>(std::move(sl.map));
			ObjFile bc;
			bc.map.data = mapOwner->data;
			bc.map.size = mapOwner->size;
			bc.map.ownedMmap = false;
			bc.displayPath = mapOwner->path;
			bc.isBitcode = true;
			ctx.objs.push_back(std::move(bc));
			ctx.ownedMaps.push_back(std::move(mapOwner));
		}
	}

	// Recursively load re-exported child dylibs (e.g. libSystem.B.dylib -> libsystem_c.dylib).
	mediocre::FlatMap<std::string, uint32_t, mediocre::DefaultHash> loadedDylibs;
	for (uint32_t di = 0; di < ctx.dylibs.size(); ++di)
		loadedDylibs.try_emplace(ctx.dylibs[di].installName, di);

	auto resolveReexpPath = [&](std::string_view rp) -> std::string {
		if (rp.empty() || rp[0] != '/')
			return "";
		for (const char* sdk : ctx.opts->sdkPaths()) {
			if (!sdk)
				continue;
			std::string cand(sdk);
			cand.append(rp.data(), rp.size());
			struct stat st;
			if (::stat(cand.c_str(), &st) == 0 && S_ISREG(st.st_mode))
				return cand;
		}
		std::string direct(rp);
		struct stat st;
		if (::stat(direct.c_str(), &st) == 0 && S_ISREG(st.st_mode))
			return direct;
		return "";
	};

	for (size_t di = 0; di < ctx.dylibs.size(); ++di) {
		const uint32_t umbrella = (ctx.dylibs[di].umbrellaDylibIdx != kInvalidIdx)
			? ctx.dylibs[di].umbrellaDylibIdx
			: static_cast<uint32_t>(di);
		const size_t nReexp = ctx.dylibs[di].reexportPaths.size();
		for (size_t ri = 0; ri < nReexp; ++ri) {
			std::string_view rp = ctx.dylibs[di].reexportPaths[ri];
			std::string key(rp);
			if (loadedDylibs.find(key) != loadedDylibs.end())
				continue;
			std::string resolved = resolveReexpPath(rp);
			if (resolved.empty())
				continue;
			DylibFile child;
			std::vector<std::string> expNames, reexps;
			std::vector<uint32_t> expFlags;
			std::string err;
			if (!parseDylibFile(resolved, child, expNames, expFlags, reexps, false, err)) {
				child.map.unmap();
				continue;
			}
			child.isReexported = true;
			child.umbrellaDylibIdx = umbrella;
			child.exports.reserve(expNames.size());
			for (size_t k = 0; k < expNames.size(); ++k) {
				ctx.ownedStrings.push_back(std::move(expNames[k]));
				DylibExport de;
				de.name = ctx.ownedStrings.back();
				de.flags = expFlags[k];
				de.isWeakDef = (de.flags & mo::kExportFlagsWeakDef) != 0;
				de.isReexport = (de.flags & mo::kExportFlagsReexport) != 0;
				child.exports.push_back(de);
			}
			for (auto& cr : reexps) {
				ctx.ownedStrings.push_back(std::move(cr));
				child.reexportPaths.push_back(ctx.ownedStrings.back());
			}
			uint32_t childIdx = static_cast<uint32_t>(ctx.dylibs.size());
			loadedDylibs.try_emplace(child.installName, childIdx);
			ctx.dylibs.push_back(std::move(child));
		}
	}

	return true;
}

} // namespace fast
