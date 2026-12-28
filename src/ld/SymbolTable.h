#ifndef __SYMBOL_TABLE_H__
#define __SYMBOL_TABLE_H__

#include <cstdint>
#include <string_view>
#include <unordered_set>
#include <vector>

#include "Containers.h"
#include "MediocreRuntime.hpp"
#include "Options.h"
#include "ld.hpp"

namespace ld {
namespace tool {

class SymbolTable : public ld::IndirectBindingTable
{
public:
	typedef uint32_t IndirectBindingSlot;

private:
	using NameToSlot = mediocre::FlatMap<std::string_view, IndirectBindingSlot,
	                                     mediocre::StringViewHash, mediocre::StringViewEq>;
	using SlotToName = mediocre::FlatMap<IndirectBindingSlot, std::string_view>;

	struct ContentHash {
		const ld::IndirectBindingTable* ibt = nullptr;
		size_t operator()(const ld::Atom* atom) const noexcept;
	};
	struct ContentEq {
		bool operator()(const ld::Atom* left, const ld::Atom* right) const noexcept;
	};
	using ContentToSlot = mediocre::FlatMap<const ld::Atom*, IndirectBindingSlot, ContentHash, ContentEq>;

	struct ReferencesHash {
		const ld::IndirectBindingTable* ibt = nullptr;
		size_t operator()(const ld::Atom* atom) const noexcept;
	};
	struct ReferencesEq {
		const ld::IndirectBindingTable* ibt = nullptr;
		bool operator()(const ld::Atom* left, const ld::Atom* right) const noexcept;
	};
	using ReferencesToSlot = mediocre::FlatMap<const ld::Atom*, IndirectBindingSlot, ReferencesHash, ReferencesEq>;

	struct CStringAtomHash {
		const ld::IndirectBindingTable* ibt = nullptr;
		size_t operator()(const ld::Atom* atom) const noexcept;
	};
	struct CStringAtomEq {
		bool operator()(const ld::Atom* left, const ld::Atom* right) const noexcept;
	};
	using CStringToSlot = mediocre::FlatMap<const ld::Atom*, IndirectBindingSlot, CStringAtomHash, CStringAtomEq>;

	struct UTF16Hash {
		const ld::IndirectBindingTable* ibt = nullptr;
		size_t operator()(const ld::Atom* atom) const noexcept;
	};
	struct UTF16Eq {
		bool operator()(const ld::Atom* left, const ld::Atom* right) const noexcept;
	};
	using UTF16StringToSlot = mediocre::FlatMap<const ld::Atom*, IndirectBindingSlot, UTF16Hash, UTF16Eq>;

	using NameToMap = mediocre::FlatMap<const char*, CStringToSlot*,
	                                    mediocre::CStringHash, mediocre::CStringEq>;

	using DuplicatedSymbolAtomList = std::vector<const ld::Atom*>;
	using DuplicateSymbols = mediocre::FlatMap<const char*, DuplicatedSymbolAtomList*,
	                                           mediocre::CStringHash, mediocre::CStringEq>;

public:
	class byNameIterator {
	public:
		byNameIterator& operator++() { ++_nameTableIterator; return *this; }
		byNameIterator operator++(int) { auto cpy = *this; ++_nameTableIterator; return cpy; }

		const ld::Atom* operator*() { return _slotTable[_nameTableIterator->second]; }
		bool operator!=(const byNameIterator& lhs) { return _nameTableIterator != lhs._nameTableIterator; }

	private:
		friend class SymbolTable;
		byNameIterator(NameToSlot::iterator it, std::vector<const ld::Atom*>& indirectTable)
			: _nameTableIterator(it), _slotTable(indirectTable) {}

		NameToSlot::iterator _nameTableIterator;
		std::vector<const ld::Atom*>& _slotTable;
	};

	SymbolTable(const Options& opts, std::vector<const ld::Atom*>& ibt, size_t inputFileCount, size_t totalObjectBytes = 0);

	bool add(const ld::Atom& atom, Options::Treatment duplicates);
	IndirectBindingSlot findSlotForName(const std::string_view& name);
	IndirectBindingSlot findSlotForContent(const ld::Atom* atom, const ld::Atom** existingAtom);
	IndirectBindingSlot findSlotForReferences(const ld::Atom* atom, const ld::Atom** existingAtom);
	const ld::Atom* atomForSlot(IndirectBindingSlot s) { return _indirectBindingTable[s]; }
	const ld::Atom* atomForName(const std::string_view& name) const;
	unsigned int updateCount() { return _indirectBindingTable.size(); }
	void undefines(std::vector<std::string_view>& undefines);
	void tentativeDefs(std::vector<std::string_view>& undefines);
	void mustPreserveForBitcode(std::unordered_set<const char*>& syms);
	void removeDeadAtoms();
	bool hasName(const std::string_view& name);
	bool hasTentativeDefinitions() { return _hasTentativeDefinitions; }
	byNameIterator begin() { return byNameIterator(_byNameTable.begin(), _indirectBindingTable); }
	byNameIterator end() { return byNameIterator(_byNameTable.end(), _indirectBindingTable); }
	const std::vector<const ld::Atom*>& atoms() const { return _indirectBindingTable; }

	void printStatistics();
	void removeDeadUndefs(std::vector<const ld::Atom*>& allAtoms, const std::unordered_set<const ld::Atom*>& keep);

	// from ld::IndirectBindingTable
	const char* indirectName(IndirectBindingSlot slot) const override;
	const ld::Atom* indirectAtom(IndirectBindingSlot slot) const override;

	void checkDuplicateSymbols() const;
	static void markCoalescedAway(const ld::Atom* atom);

private:
	bool addByName(const ld::Atom& atom, Options::Treatment duplicates);
	bool addByContent(const ld::Atom& atom);
	bool addByReferences(const ld::Atom& atom);

	void addDuplicateSymbol(DuplicateSymbols& dups, const char* symbol, const ld::Atom* atom);
	void addDuplicateSymbolError(const char* name, const ld::Atom* atom);
	void addDuplicateSymbolWarning(const char* name, const ld::Atom* atom);

	const Options& _options;
	mediocre::Arena _arena;
	NameToSlot _byNameTable;
	std::vector<std::string_view> _slotNames;
	ContentToSlot _literal4Table;
	ContentToSlot _literal8Table;
	ContentToSlot _literal16Table;
	UTF16StringToSlot _utf16Table;
	CStringToSlot _cstringTable;
	NameToMap _nonStdCStringSectionToMap;
	ReferencesToSlot _nonLazyPointerTable;
	ReferencesToSlot _threadPointerTable;
	ReferencesToSlot _cfStringTable;
	ReferencesToSlot _objc2ClassRefTable;
	ReferencesToSlot _pointerToCStringTable;
	std::vector<const ld::Atom*>& _indirectBindingTable;
	bool _hasTentativeDefinitions;

	DuplicateSymbols _duplicateSymbolErrors;
	DuplicateSymbols _duplicateSymbolWarnings;
};

} // namespace tool
} // namespace ld

#endif // __SYMBOL_TABLE_H__
