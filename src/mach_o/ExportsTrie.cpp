#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <mach-o/loader.h>

#include <algorithm>
#include <vector>

#include "ExportsTrie.h"
#include "MediocreRuntime.hpp"

namespace mach_o {

static inline uint32_t uleb128_size(uint64_t value) noexcept
{
	if (value < (1ULL << 7))  return 1;
	if (value < (1ULL << 14)) return 2;
	if (value < (1ULL << 21)) return 3;
	if (value < (1ULL << 28)) return 4;
	if (value < (1ULL << 35)) return 5;
	if (value < (1ULL << 42)) return 6;
	if (value < (1ULL << 49)) return 7;
	if (value < (1ULL << 56)) return 8;
	if (value < (1ULL << 63)) return 9;
	return 10;
}

static inline uint8_t* write_uleb128(uint8_t* out, uint64_t value)
{
	do {
		uint8_t byte = static_cast<uint8_t>(value & 0x7F);
		value >>= 7;
		if (value != 0)
			byte |= 0x80;
		*out++ = byte;
	} while (value != 0);
	return out;
}

static inline size_t common_prefix_len(std::string_view a, std::string_view b)
{
	const size_t n = std::min(a.size(), b.size());
	size_t i = 0;
	while (i + 8 <= n) {
		uint64_t wa, wb;
		memcpy(&wa, a.data() + i, 8);
		memcpy(&wb, b.data() + i, 8);
		if (wa != wb)
			return i + (static_cast<size_t>(__builtin_ctzll(wa ^ wb)) >> 3);
		i += 8;
	}
	while (i < n && a[i] == b[i])
		++i;
	return i;
}

static inline bool nameLess(std::string_view a, std::string_view b) noexcept
{
	const size_t n = std::min(a.size(), b.size());
	const int c = (n > 0) ? memcmp(a.data(), b.data(), n) : 0;
	return (c != 0) ? (c < 0) : (a.size() < b.size());
}

const uint8_t* GenericTrie::bytes(size_t& size)
{
	size = static_cast<size_t>(_trieEnd - _trieStart);
	return _trieStart;
}

GenericTrie::GenericTrie(size_t count, const std::vector<uint8_t>& terminalBuffer, Getter get)
{
	buildTrieBytes(count, terminalBuffer, get);
}

template <typename EntryT>
static void parallelSortEntries(std::vector<EntryT>& entries)
{
	const size_t n = entries.size();
	auto cmp = [](const EntryT& a, const EntryT& b) noexcept { return nameLess(a.name, b.name); };
	if (n <= 1 || std::is_sorted(entries.begin(), entries.end(), cmp))
		return;
	const unsigned threads = mediocre::effectiveThreads();
	if (n < 4096 || threads <= 1) {
		std::sort(entries.begin(), entries.end(), cmp);
		return;
	}

	const size_t chunks = std::min<size_t>(threads, 8);
	std::vector<size_t> bounds(chunks + 1);
	for (size_t i = 0; i <= chunks; ++i)
		bounds[i] = (n * i) / chunks;

	mediocre::parallelFor(chunks, [&](size_t c) {
		std::sort(entries.begin() + static_cast<ptrdiff_t>(bounds[c]),
		          entries.begin() + static_cast<ptrdiff_t>(bounds[c + 1]), cmp);
	});

	// Pairwise merge tree.
	for (size_t step = 1; step < chunks; step *= 2) {
		const size_t pairs = (chunks + step * 2 - 1) / (step * 2);
		mediocre::parallelFor(pairs, [&](size_t p) {
			const size_t left = p * step * 2;
			const size_t mid = left + step;
			if (mid >= chunks)
				return;
			const size_t right = std::min(chunks, mid + step);
			std::inplace_merge(entries.begin() + static_cast<ptrdiff_t>(bounds[left]),
			                   entries.begin() + static_cast<ptrdiff_t>(bounds[mid]),
			                   entries.begin() + static_cast<ptrdiff_t>(bounds[right]), cmp);
		});
	}
}

void GenericTrie::buildTrieBytes(size_t entriesCount, const std::vector<uint8_t>& terminalBuffer, Getter get)
{
	static constexpr uint32_t kNone = UINT32_MAX;

	struct FlatNode {
		std::string_view edge;
		uint32_t termOffset = 0;
		uint32_t termSize = 0;
		uint32_t firstChild = kNone;
		uint32_t lastChild = kNone;
		uint32_t nextSibling = kNone;
		uint32_t childCount = 0;
		uint32_t trieOffset = 0;
		uint32_t depth = 0;
		bool hasTerminal = false;
	};

	std::vector<WriterEntry> entries;
	entries.reserve(entriesCount);
	for (size_t i = 0; i < entriesCount; ++i)
		entries.push_back(get(i));

	parallelSortEntries(entries);

	std::vector<FlatNode> nodes;
	nodes.reserve(entries.size() * 2 + 1);
	nodes.emplace_back(); // root

	auto addChild = [&](uint32_t parentIdx, uint32_t childIdx) {
		FlatNode& p = nodes[parentIdx];
		if (p.lastChild == kNone) {
			p.firstChild = childIdx;
			p.lastChild = childIdx;
		} else {
			nodes[p.lastChild].nextSibling = childIdx;
			p.lastChild = childIdx;
		}
		++p.childCount;
	};

	std::vector<uint32_t> stack;
	stack.reserve(64);
	stack.push_back(0);

	std::string_view prevName;
	bool hasPrev = false;

	for (const WriterEntry& e : entries) {
		if (hasPrev && e.name == prevName && e.terminalStride.size != 0) {
			std::vector<char> cstr(e.name.size() + 1);
			if (!e.name.empty())
				memcpy(cstr.data(), e.name.data(), e.name.size());
			cstr[e.name.size()] = '\0';
			_buildError = Error("duplicate symbol '%s'", cstr.data());
			return;
		}

		if (e.name.empty()) {
			nodes[0].termOffset = e.terminalStride.offset;
			nodes[0].termSize = e.terminalStride.size;
			nodes[0].hasTerminal = (e.terminalStride.size != 0);
			prevName = e.name;
			hasPrev = true;
			continue;
		}

		const size_t lcp = hasPrev ? common_prefix_len(prevName, e.name) : 0;

		while (stack.size() > 1 && nodes[stack.back()].depth > lcp) {
			const uint32_t topIdx = stack.back();
			const uint32_t parentIdx = stack[stack.size() - 2];
			if (nodes[parentIdx].depth < lcp) {
				const uint32_t splitLen = static_cast<uint32_t>(lcp - nodes[parentIdx].depth);
				const uint32_t midIdx = static_cast<uint32_t>(nodes.size());
				nodes.emplace_back();

				FlatNode& mid = nodes[midIdx];
				FlatNode& top = nodes[topIdx];
				FlatNode& parent = nodes[parentIdx];

				mid.edge = top.edge.substr(0, splitLen);
				mid.depth = static_cast<uint32_t>(lcp);
				mid.firstChild = topIdx;
				mid.lastChild = topIdx;
				mid.childCount = 1;
				mid.nextSibling = top.nextSibling;

				top.edge = top.edge.substr(splitLen);
				top.nextSibling = kNone;

				if (parent.firstChild == topIdx) {
					parent.firstChild = midIdx;
					parent.lastChild = midIdx;
				} else {
					uint32_t cur = parent.firstChild;
					while (nodes[cur].nextSibling != topIdx)
						cur = nodes[cur].nextSibling;
					nodes[cur].nextSibling = midIdx;
					parent.lastChild = midIdx;
				}

				stack.back() = midIdx;
				break;
			}
			stack.pop_back();
		}

		const uint32_t parentIdx = stack.back();
		const uint32_t parentDepth = nodes[parentIdx].depth;
		if (parentDepth == e.name.size()) {
			nodes[parentIdx].termOffset = e.terminalStride.offset;
			nodes[parentIdx].termSize = e.terminalStride.size;
			nodes[parentIdx].hasTerminal = (e.terminalStride.size != 0);
		} else {
			const uint32_t leafIdx = static_cast<uint32_t>(nodes.size());
			nodes.emplace_back();
			FlatNode& leaf = nodes[leafIdx];
			leaf.edge = e.name.substr(parentDepth);
			leaf.depth = static_cast<uint32_t>(e.name.size());
			leaf.termOffset = e.terminalStride.offset;
			leaf.termSize = e.terminalStride.size;
			leaf.hasTerminal = (e.terminalStride.size != 0);
			addChild(parentIdx, leafIdx);
			stack.push_back(leafIdx);
		}

		prevName = e.name;
		hasPrev = true;
	}

	// Seed offset estimates so uleb128 sizes converge in ~2 passes instead of 5.
	for (size_t i = 0; i < nodes.size(); ++i)
		nodes[i].trieOffset = static_cast<uint32_t>(i * 11);

	uint32_t totalSize = 0;
	bool more;
	do {
		uint32_t curOffset = 0;
		more = false;
		for (FlatNode& node : nodes) {
			uint32_t nodeSize = 1;
			if (node.hasTerminal)
				nodeSize = node.termSize + uleb128_size(node.termSize);
			nodeSize += 1;
			for (uint32_t ci = node.firstChild; ci != kNone; ci = nodes[ci].nextSibling) {
				const FlatNode& child = nodes[ci];
				nodeSize += static_cast<uint32_t>(child.edge.size()) + 1 + uleb128_size(child.trieOffset);
			}
			if (node.trieOffset != curOffset) {
				node.trieOffset = curOffset;
				more = true;
			}
			curOffset += nodeSize;
		}
		totalSize = curOffset;
	} while (more);

	const size_t paddedSize = (static_cast<size_t>(totalSize) + 7u) & ~size_t{7};
	_trieBytes.resize(paddedSize);
	uint8_t* out = _trieBytes.data();
	const uint8_t* termBase = terminalBuffer.data();

	for (const FlatNode& node : nodes) {
		assert(static_cast<uint32_t>(out - _trieBytes.data()) == node.trieOffset);
		if (node.hasTerminal) {
			out = write_uleb128(out, node.termSize);
			memcpy(out, termBase + node.termOffset, node.termSize);
			out += node.termSize;
		} else {
			*out++ = 0;
		}
		*out++ = static_cast<uint8_t>(node.childCount);
		for (uint32_t ci = node.firstChild; ci != kNone; ci = nodes[ci].nextSibling) {
			const FlatNode& child = nodes[ci];
			if (!child.edge.empty()) {
				memcpy(out, child.edge.data(), child.edge.size());
				out += child.edge.size();
			}
			*out++ = '\0';
			out = write_uleb128(out, child.trieOffset);
		}
	}

	if (paddedSize > totalSize)
		memset(out, 0, paddedSize - totalSize);

	_trieStart = _trieBytes.data();
	_trieEnd = _trieBytes.data() + _trieBytes.size();
}

void GenericTrie::append_uleb128(uint64_t value, std::vector<uint8_t>& out)
{
	uint8_t buf[10];
	uint8_t* end = write_uleb128(buf, value);
	out.insert(out.end(), buf, end);
}

void GenericTrie::append_string(const std::string_view& str, std::vector<uint8_t>& out)
{
	const uint8_t* p = reinterpret_cast<const uint8_t*>(str.data());
	out.insert(out.end(), p, p + str.size());
	out.push_back('\0');
}

GenericTrie::WriterEntry ExportsTrie::exportToEntry(const Export& exportInfo, std::vector<uint8_t>& temp)
{
	size_t tempStartLen = temp.size();
	if (!exportInfo.name.empty()) {
		if (exportInfo.flags & EXPORT_SYMBOL_FLAGS_REEXPORT) {
			std::string_view importName = exportInfo.importName;
			if (importName == exportInfo.name)
				importName = "";
			const size_t need = 20 + importName.size() + 1;
			temp.resize(tempStartLen + need);
			uint8_t* p = temp.data() + tempStartLen;
			p = write_uleb128(p, exportInfo.flags);
			p = write_uleb128(p, exportInfo.other);
			if (!importName.empty()) {
				memcpy(p, importName.data(), importName.size());
				p += importName.size();
			}
			*p++ = '\0';
			temp.resize(static_cast<size_t>(p - temp.data()));
		} else if (exportInfo.flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER) {
			uint8_t buf[30];
			uint8_t* p = write_uleb128(buf, exportInfo.flags);
			p = write_uleb128(p, exportInfo.offset);
			p = write_uleb128(p, exportInfo.other);
			temp.insert(temp.end(), buf, p);
		} else {
			uint8_t buf[20];
			uint8_t* p = write_uleb128(buf, exportInfo.flags);
			p = write_uleb128(p, exportInfo.offset);
			temp.insert(temp.end(), buf, p);
		}
	}
	WriterEntry entry;
	entry.name = exportInfo.name;
	entry.terminalStride = { static_cast<uint32_t>(tempStartLen), static_cast<uint32_t>(temp.size() - tempStartLen) };
	return entry;
}

ExportsTrie::ExportsTrie(size_t exportsCount, Getter getter)
 : GenericTrie(nullptr, 0)
{
	std::vector<uint8_t> temp;
	temp.reserve(exportsCount * 12);
	buildTrieBytes(exportsCount, temp, [&](size_t index) {
		return exportToEntry(getter(index), temp);
	});
}

ExportsTrie::ExportsTrie(const std::vector<Export>& exports)
 : GenericTrie(nullptr, 0)
{
	std::vector<uint8_t> temp;
	temp.reserve(exports.size() * 12);
	buildTrieBytes(exports.size(), temp, [&](size_t index) {
		return exportToEntry(exports[index], temp);
	});
}

} // namespace mach_o
