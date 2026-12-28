#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "InputFiles.h"
#include "Options.h"
#include "SymbolTable.h"
#include "ld.hpp"

namespace ld {
namespace tool {

SymbolTable::SymbolTable(const Options& opts, std::vector<const ld::Atom*>& ibt, size_t inputFileCount)
	: _options(opts),
	  _literal4Table(0, ContentHash{this}, ContentEq{}),
	  _literal8Table(0, ContentHash{this}, ContentEq{}),
	  _literal16Table(0, ContentHash{this}, ContentEq{}),
	  _utf16Table(0, UTF16Hash{this}, UTF16Eq{}),
	  _cstringTable(1024, CStringAtomHash{this}, CStringAtomEq{}),
	  _nonLazyPointerTable(0, ReferencesHash{this}, ReferencesEq{this}),
	  _threadPointerTable(0, ReferencesHash{this}, ReferencesEq{this}),
	  _cfStringTable(0, ReferencesHash{this}, ReferencesEq{this}),
	  _objc2ClassRefTable(0, ReferencesHash{this}, ReferencesEq{this}),
	  _pointerToCStringTable(0, ReferencesHash{this}, ReferencesEq{this}),
	  _indirectBindingTable(ibt),
	  _hasTentativeDefinitions(false)
{
	const size_t bucketGuess = std::clamp<size_t>(inputFileCount * 64, 256, 1u << 20);
	ibt.reserve(bucketGuess);
	_byNameTable.reserve(bucketGuess);
	_byNameReverseTable.reserve(bucketGuess);
}

size_t SymbolTable::ContentHash::operator()(const ld::Atom* atom) const noexcept
{
	return atom->contentHash(*ibt);
}

bool SymbolTable::ContentEq::operator()(const ld::Atom* left, const ld::Atom* right) const noexcept
{
	if (left == right)
		return true;
	if (left->size() != right->size())
		return false;
	return std::memcmp(left->rawContentPointer(), right->rawContentPointer(), left->size()) == 0;
}

size_t SymbolTable::CStringAtomHash::operator()(const ld::Atom* atom) const noexcept
{
	return atom->contentHash(*ibt);
}

bool SymbolTable::CStringAtomEq::operator()(const ld::Atom* left, const ld::Atom* right) const noexcept
{
	if (left == right)
		return true;
	return std::strcmp(reinterpret_cast<const char*>(left->rawContentPointer()),
	                   reinterpret_cast<const char*>(right->rawContentPointer())) == 0;
}

size_t SymbolTable::UTF16Hash::operator()(const ld::Atom* atom) const noexcept
{
	return atom->contentHash(*ibt);
}

bool SymbolTable::UTF16Eq::operator()(const ld::Atom* left, const ld::Atom* right) const noexcept
{
	if (left == right)
		return true;
	if (left->size() != right->size())
		return false;
	unsigned int amount = left->size() - 2;
	return std::memcmp(left->rawContentPointer(), right->rawContentPointer(), amount) == 0;
}

size_t SymbolTable::ReferencesHash::operator()(const ld::Atom* atom) const noexcept
{
	return atom->contentHash(*ibt);
}

bool SymbolTable::ReferencesEq::operator()(const ld::Atom* left, const ld::Atom* right) const noexcept
{
	return left->canCoalesceWith(*right, *ibt);
}

void SymbolTable::addDuplicateSymbolError(const char* name, const ld::Atom* atom)
{
	addDuplicateSymbol(_duplicateSymbolErrors, name, atom);
}

void SymbolTable::addDuplicateSymbolWarning(const char* name, const ld::Atom* atom)
{
	addDuplicateSymbol(_duplicateSymbolWarnings, name, atom);
}

void SymbolTable::addDuplicateSymbol(DuplicateSymbols& dups, const char* name, const ld::Atom* atom)
{
	auto [it, inserted] = dups.try_emplace(name, nullptr);
	if (inserted)
		it->second = _arena.make<DuplicatedSymbolAtomList>();
	DuplicatedSymbolAtomList* atoms = it->second;
	for (const ld::Atom* existing : *atoms) {
		if (std::strcmp(existing->safeFilePath(), atom->safeFilePath()) == 0)
			return;
	}
	atoms->push_back(atom);
}

#ifndef BUILDING_TOOLS
void SymbolTable::checkDuplicateSymbols() const
{
	bool foundDuplicate = false;
	if (!_duplicateSymbolErrors.empty()) {
		std::vector<const char*> keys;
		keys.reserve(_duplicateSymbolErrors.size());
		for (const auto& kv : _duplicateSymbolErrors)
			keys.push_back(kv.first);
		std::sort(keys.begin(), keys.end(), [](const char* a, const char* b) {
			return std::strcmp(a, b) < 0;
		});
		for (const char* name : keys) {
			const DuplicatedSymbolAtomList* atoms = _duplicateSymbolErrors.at(name);
			bool reportDuplicate = true;
			if (_options.deadCodeStrip()) {
				reportDuplicate = false;
				for (const ld::Atom* a : *atoms) {
					if (a->live()) {
						reportDuplicate = true;
						break;
					}
				}
			}
			if (reportDuplicate) {
				foundDuplicate = true;
				std::fprintf(stderr, "duplicate symbol '%s' in:\n", _options.demangleSymbol(name));
				for (const ld::Atom* a : *atoms)
					std::fprintf(stderr, "    %s\n", a->safeFilePath());
			}
		}
		if (foundDuplicate)
			throwf("%d duplicate symbol%s", (int)_duplicateSymbolErrors.size(), _duplicateSymbolErrors.size() == 1 ? "" : "s");
	}

	if (!_duplicateSymbolWarnings.empty()) {
		std::vector<const char*> keys;
		keys.reserve(_duplicateSymbolWarnings.size());
		for (const auto& kv : _duplicateSymbolWarnings)
			keys.push_back(kv.first);
		std::sort(keys.begin(), keys.end(), [](const char* a, const char* b) {
			return std::strcmp(a, b) < 0;
		});
		for (const char* name : keys) {
			std::string msg = "duplicate symbol '" + std::string(_options.demangleSymbol(name)) + "' in:";
			for (const ld::Atom* atom : *_duplicateSymbolWarnings.at(name)) {
				msg += "\n    ";
				msg += atom->safeFilePath();
			}
			warning("%s", msg.c_str());
		}
	}
}
#endif

class NameCollisionResolution {
public:
	NameCollisionResolution(const ld::Atom& a, const ld::Atom& b, Options::Treatment duplicates, const Options& options)
		: _atomA(a), _atomB(b), _options(options), _chosen(&a), _reportDuplicate(false), _duplicates(duplicates) {
		pickAtom();
	}

	const ld::Atom& chosen() { return *_chosen; }
	bool choseAtom(const ld::Atom& atom) { return _chosen == &atom; }
	bool reportDuplicateError() { return _reportDuplicate && (_duplicates == Options::Treatment::kError); }
	bool reportDuplicateWarning() { return _reportDuplicate && (_duplicates == Options::Treatment::kWarning); }

private:
	const ld::Atom& _atomA;
	const ld::Atom& _atomB;
	const Options& _options;
	const ld::Atom* _chosen;
	bool _reportDuplicate;
	Options::Treatment _duplicates;

	void pickAtom(const ld::Atom& atom) { _chosen = &atom; }
	void pickAtomA() { pickAtom(_atomA); }
	void pickAtomB() { pickAtom(_atomB); }
	void pickAOrB(bool pickA) { if (pickA) pickAtomA(); else pickAtomB(); }
	void pickHigherOrdinal() { pickAOrB(_atomA.file()->ordinal() < _atomB.file()->ordinal()); }
	void pickLowerOrdinal() { pickAOrB(_atomA.file()->ordinal() > _atomB.file()->ordinal()); }

	void pickLargerSize() {
		if (_atomA.size() == _atomB.size())
			pickLowerOrdinal();
		else
			pickAOrB(_atomA.size() > _atomB.size());
	}

	void pickGreaterAlignment() {
		pickAOrB(_atomA.alignment().trailingZeros() > _atomB.alignment().trailingZeros());
	}

	void pickBetweenRegularAtoms() {
		if (_atomA.combine() == ld::Atom::combineByName) {
			if (_atomB.combine() == ld::Atom::combineByName) {
				const bool aIsLTO = (_atomA.contentType() == ld::Atom::typeLTOtemporary);
				const bool bIsLTO = (_atomB.contentType() == ld::Atom::typeLTOtemporary);
				if (aIsLTO != bIsLTO) {
					pickAOrB(!aIsLTO);
				} else if (_atomA.autoHide() != _atomB.autoHide()) {
					pickAOrB(!_atomA.autoHide());
				} else if (_atomA.autoHide() && _atomB.autoHide()) {
					pickGreaterAlignment();
				} else if (_atomA.scope() != _atomB.scope()) {
					pickAOrB(_atomA.scope() == ld::Atom::scopeGlobal);
				} else {
					pickGreaterAlignment();
				}
			} else {
				pickAtomB();
			}
		} else if (_atomB.combine() == ld::Atom::combineByName) {
			pickAtomA();
		} else if (_atomA.section().type() == ld::Section::typeMachHeader) {
			pickAtomA();
		} else if (_atomB.section().type() == ld::Section::typeMachHeader) {
			pickAtomB();
		} else {
			switch (_duplicates) {
				case Options::Treatment::kError:
					_reportDuplicate = true;
					break;
				case Options::Treatment::kWarning:
					pickLowerOrdinal();
					_reportDuplicate = true;
					break;
				case Options::Treatment::kSuppress:
					pickLowerOrdinal();
					break;
				default:
					break;
			}
		}
	}

	void pickCommonsMode(const ld::Atom& dylib, const ld::Atom& proxy) {
		switch (_options.commonsMode()) {
			case Options::kCommonsIgnoreDylibs:
				if (_options.warnCommons())
					warning("using common symbol %s from %s and ignoring definition from dylib %s",
					        proxy.name(), proxy.safeFilePath(), dylib.safeFilePath());
				pickAtom(dylib);
				break;
			case Options::kCommonsOverriddenByDylibs:
				if (_options.warnCommons())
					warning("replacing common symbol %s from %s with true definition from dylib %s",
					        proxy.name(), proxy.safeFilePath(), dylib.safeFilePath());
				pickAtom(proxy);
				break;
			case Options::kCommonsConflictsDylibsError:
				throwf("common symbol %s from %s conflicts with definition from dylib %s",
				       proxy.name(), proxy.safeFilePath(), dylib.safeFilePath());
		}
	}

	void pickProxyAtom() {
		if (_atomA.combine() == ld::Atom::combineByName)
			pickAtomB();
		else if (_atomB.combine() == ld::Atom::combineByName)
			pickAtomA();
		else
			throwf("symbol %s exported from both %s and %s\n", _atomA.name(), _atomA.safeFilePath(), _atomB.safeFilePath());
	}

	void pickAtom() {
		switch (_atomA.definition()) {
			case ld::Atom::definitionRegular:
				switch (_atomB.definition()) {
					case ld::Atom::definitionRegular: pickBetweenRegularAtoms(); break;
					case ld::Atom::definitionTentative:
						if (_atomB.size() > _atomA.size())
							warning("tentative definition of '%s' with size %llu from '%s' is being replaced by real definition of smaller size %llu from '%s'",
							        _atomA.name(), _atomB.size(), _atomB.safeFilePath(), _atomA.size(), _atomA.safeFilePath());
						pickAtomA();
						break;
					case ld::Atom::definitionAbsolute:
						_reportDuplicate = true;
						pickHigherOrdinal();
						break;
					case ld::Atom::definitionProxy: pickAtomA(); break;
				}
				break;
			case ld::Atom::definitionTentative:
				switch (_atomB.definition()) {
					case ld::Atom::definitionRegular:
						if (_atomA.size() > _atomB.size())
							warning("tentative definition of '%s' with size %llu from '%s' is being replaced by real definition of smaller size %llu from '%s'",
							        _atomA.name(), _atomA.size(), _atomA.safeFilePath(), _atomB.size(), _atomB.safeFilePath());
						pickAtomB();
						break;
					case ld::Atom::definitionTentative: pickLargerSize(); break;
					case ld::Atom::definitionAbsolute: pickHigherOrdinal(); break;
					case ld::Atom::definitionProxy: pickCommonsMode(_atomA, _atomB); break;
				}
				break;
			case ld::Atom::definitionAbsolute:
				switch (_atomB.definition()) {
					case ld::Atom::definitionRegular:
						_reportDuplicate = true;
						pickHigherOrdinal();
						break;
					case ld::Atom::definitionTentative: pickAtomA(); break;
					case ld::Atom::definitionAbsolute:
						_reportDuplicate = true;
						pickHigherOrdinal();
						break;
					case ld::Atom::definitionProxy: pickAtomA(); break;
				}
				break;
			case ld::Atom::definitionProxy:
				switch (_atomB.definition()) {
					case ld::Atom::definitionRegular: pickAtomB(); break;
					case ld::Atom::definitionTentative: pickCommonsMode(_atomB, _atomA); break;
					case ld::Atom::definitionAbsolute: pickAtomB(); break;
					case ld::Atom::definitionProxy: pickProxyAtom(); break;
				}
				break;
		}
	}
};

bool SymbolTable::addByName(const ld::Atom& newAtom, Options::Treatment duplicates)
{
	bool useNew = true;
	assert(newAtom.name() != NULL);
	const char* name = newAtom.name();
	IndirectBindingSlot slot = this->findSlotForName(name);
	const ld::Atom* existingAtom = _indirectBindingTable[slot];
	if (existingAtom != NULL) {
		assert(&newAtom != existingAtom);
		NameCollisionResolution picker(newAtom, *existingAtom, duplicates, _options);
		if (picker.reportDuplicateError()) {
			addDuplicateSymbolError(name, existingAtom);
			addDuplicateSymbolError(name, &newAtom);
		} else if (picker.reportDuplicateWarning()) {
			addDuplicateSymbolWarning(name, existingAtom);
			addDuplicateSymbolWarning(name, &newAtom);
		}
		useNew = picker.choseAtom(newAtom);
	}
	if (useNew) {
		_indirectBindingTable[slot] = &newAtom;
		if (existingAtom != NULL)
			markCoalescedAway(existingAtom);
		if (newAtom.definition() == ld::Atom::definitionTentative)
			_hasTentativeDefinitions = true;
	} else {
		markCoalescedAway(&newAtom);
	}
	return useNew && (existingAtom != NULL);
}

bool SymbolTable::addByContent(const ld::Atom& newAtom)
{
	bool useNew = true;
	const ld::Atom* existingAtom;
	IndirectBindingSlot slot = this->findSlotForContent(&newAtom, &existingAtom);
	if (existingAtom != NULL)
		useNew = (newAtom.alignment().trailingZeros() > existingAtom->alignment().trailingZeros());
	if (useNew) {
		_indirectBindingTable[slot] = &newAtom;
		if (existingAtom != NULL)
			markCoalescedAway(existingAtom);
	} else {
		_indirectBindingTable[slot] = existingAtom;
		if (existingAtom != &newAtom)
			markCoalescedAway(&newAtom);
	}
	return useNew && (existingAtom != NULL);
}

bool SymbolTable::addByReferences(const ld::Atom& newAtom)
{
	bool useNew = true;
	const ld::Atom* existingAtom;
	IndirectBindingSlot slot = this->findSlotForReferences(&newAtom, &existingAtom);
	if (existingAtom != NULL)
		useNew = (newAtom.alignment().trailingZeros() > existingAtom->alignment().trailingZeros());
	if (useNew) {
		_indirectBindingTable[slot] = &newAtom;
		if (existingAtom != NULL)
			markCoalescedAway(existingAtom);
	} else if (existingAtom != &newAtom) {
		markCoalescedAway(&newAtom);
	}
	return useNew && (existingAtom != NULL);
}

bool SymbolTable::add(const ld::Atom& atom, Options::Treatment duplicates)
{
	assert(atom.scope() != ld::Atom::scopeTranslationUnit);
	switch (atom.combine()) {
		case ld::Atom::combineNever:
		case ld::Atom::combineByName:
			return this->addByName(atom, duplicates);
		case ld::Atom::combineByNameAndContent:
			return this->addByContent(atom);
		case ld::Atom::combineByNameAndReferences:
			return this->addByReferences(atom);
	}
	return false;
}

void SymbolTable::markCoalescedAway(const ld::Atom* atom)
{
	(const_cast<ld::Atom*>(atom))->setCoalescedAway();
	for (ld::Fixup::iterator fit = atom->fixupsBegin(), fend = atom->fixupsEnd(); fit != fend; ++fit) {
		switch (fit->kind) {
			case ld::Fixup::kindNoneGroupSubordinate:
			case ld::Fixup::kindNoneGroupSubordinateFDE:
			case ld::Fixup::kindNoneGroupSubordinateLSDA:
				assert(fit->binding == ld::Fixup::bindingDirectlyBound);
				markCoalescedAway(fit->u.target);
				break;
			default:
				break;
		}
	}
}

void SymbolTable::undefines(std::vector<std::string_view>& undefs)
{
	for (size_t slot = 0; slot < _indirectBindingTable.size(); ++slot) {
		if (_indirectBindingTable[slot] == NULL) {
			if (auto nameIt = _byNameReverseTable.find(static_cast<IndirectBindingSlot>(slot)); nameIt != _byNameReverseTable.end())
				undefs.push_back(nameIt->second);
		}
	}
	std::sort(undefs.begin(), undefs.end());
}

void SymbolTable::tentativeDefs(std::vector<std::string_view>& tents)
{
	for (size_t slot = 0; slot < _indirectBindingTable.size(); ++slot) {
		const ld::Atom* atom = _indirectBindingTable[slot];
		if (atom != nullptr && atom->definition() == ld::Atom::definitionTentative) {
			if (auto nameIt = _byNameReverseTable.find(static_cast<IndirectBindingSlot>(slot)); nameIt != _byNameReverseTable.end())
				tents.push_back(nameIt->second);
		}
	}
	std::sort(tents.begin(), tents.end());
}

void SymbolTable::mustPreserveForBitcode(std::unordered_set<const char*>& syms)
{
	for (const auto& entry : _byNameTable) {
		const ld::Atom* atom = _indirectBindingTable[entry.second];
		if (atom == NULL || atom->definition() == ld::Atom::definitionProxy)
			syms.insert(entry.first.data());
	}
}

bool SymbolTable::hasName(const std::string_view& name)
{
	auto pos = _byNameTable.find(name);
	if (pos == _byNameTable.end())
		return false;
	return _indirectBindingTable[pos->second] != NULL;
}

SymbolTable::IndirectBindingSlot SymbolTable::findSlotForName(const std::string_view& name)
{
	auto [pos, inserted] = _byNameTable.try_emplace(name, 0);
	if (!inserted)
		return pos->second;

	const IndirectBindingSlot slot = static_cast<IndirectBindingSlot>(_indirectBindingTable.size());
	pos->second = slot;
	_indirectBindingTable.push_back(NULL);
	_byNameReverseTable.try_emplace(slot, name);
	return slot;
}

const ld::Atom* SymbolTable::atomForName(const std::string_view& name) const
{
	auto it = _byNameTable.find(name);
	if (it == _byNameTable.end())
		return nullptr;
	return _indirectBindingTable[it->second];
}

void SymbolTable::removeDeadAtoms()
{
	// Single-pass erase_if over contiguous flat hash tables (zero extra vector / re-lookup).
	_byNameTable.erase_if([this](const auto& kv) {
		const ld::Atom* atom = _indirectBindingTable[kv.second];
		if (atom != NULL && !atom->live() && !atom->dontDeadStrip()) {
			_indirectBindingTable[kv.second] = NULL;
			_byNameReverseTable.erase(kv.second);
			return true;
		}
		return false;
	});

	auto isDead = [](const auto& kv) {
		const ld::Atom* atom = kv.first;
		return atom != NULL && !atom->live() && !atom->dontDeadStrip();
	};
	_nonLazyPointerTable.erase_if(isDead);
	_cstringTable.erase_if(isDead);
	_utf16Table.erase_if(isDead);
	_cfStringTable.erase_if(isDead);
	_literal4Table.erase_if(isDead);
	_literal8Table.erase_if(isDead);
	_literal16Table.erase_if(isDead);
}

SymbolTable::IndirectBindingSlot SymbolTable::findSlotForContent(const ld::Atom* atom, const ld::Atom** existingAtom)
{
	IndirectBindingSlot slot = 0;
	switch (atom->section().type()) {
		case ld::Section::typeCString: {
			if (auto pos = _cstringTable.find(atom); pos != _cstringTable.end()) {
				*existingAtom = _indirectBindingTable[pos->second];
				return pos->second;
			}
			slot = static_cast<IndirectBindingSlot>(_indirectBindingTable.size());
			_cstringTable.try_emplace(atom, slot);
			break;
		}
		case ld::Section::typeNonStdCString: {
			char segsect[64];
			std::snprintf(segsect, sizeof(segsect), "%s/%s", atom->section().segmentName(), atom->section().sectionName());
			CStringToSlot* map = nullptr;
			if (auto mpos = _nonStdCStringSectionToMap.find(segsect); mpos == _nonStdCStringSectionToMap.end()) {
				map = _arena.make<CStringToSlot>(64, CStringAtomHash{this}, CStringAtomEq{});
				_nonStdCStringSectionToMap.try_emplace(_arena.dup(segsect), map);
			} else {
				map = mpos->second;
			}
			if (auto cspos = map->find(atom); cspos != map->end()) {
				*existingAtom = _indirectBindingTable[cspos->second];
				return cspos->second;
			}
			slot = static_cast<IndirectBindingSlot>(_indirectBindingTable.size());
			map->try_emplace(atom, slot);
			break;
		}
		case ld::Section::typeUTF16Strings: {
			if (auto pos = _utf16Table.find(atom); pos != _utf16Table.end()) {
				*existingAtom = _indirectBindingTable[pos->second];
				return pos->second;
			}
			slot = static_cast<IndirectBindingSlot>(_indirectBindingTable.size());
			_utf16Table.try_emplace(atom, slot);
			break;
		}
		case ld::Section::typeLiteral4: {
			if (auto pos = _literal4Table.find(atom); pos != _literal4Table.end()) {
				*existingAtom = _indirectBindingTable[pos->second];
				return pos->second;
			}
			slot = static_cast<IndirectBindingSlot>(_indirectBindingTable.size());
			_literal4Table.try_emplace(atom, slot);
			break;
		}
		case ld::Section::typeLiteral8: {
			if (auto pos = _literal8Table.find(atom); pos != _literal8Table.end()) {
				*existingAtom = _indirectBindingTable[pos->second];
				return pos->second;
			}
			slot = static_cast<IndirectBindingSlot>(_indirectBindingTable.size());
			_literal8Table.try_emplace(atom, slot);
			break;
		}
		case ld::Section::typeLiteral16: {
			if (auto pos = _literal16Table.find(atom); pos != _literal16Table.end()) {
				*existingAtom = _indirectBindingTable[pos->second];
				return pos->second;
			}
			slot = static_cast<IndirectBindingSlot>(_indirectBindingTable.size());
			_literal16Table.try_emplace(atom, slot);
			break;
		}
		default:
			assert(0 && "section type does not support coalescing by content");
	}
	_indirectBindingTable.push_back(atom);
	*existingAtom = NULL;
	return slot;
}

SymbolTable::IndirectBindingSlot SymbolTable::findSlotForReferences(const ld::Atom* atom, const ld::Atom** existingAtom)
{
	ReferencesToSlot* table = nullptr;
	switch (atom->section().type()) {
		case ld::Section::typeNonLazyPointer: table = &_nonLazyPointerTable; break;
		case ld::Section::typeCFString:       table = &_cfStringTable; break;
		case ld::Section::typeObjCClassRefs:  table = &_objc2ClassRefTable; break;
		case ld::Section::typeCStringPointer: table = &_pointerToCStringTable; break;
		case ld::Section::typeTLVPointers:    table = &_threadPointerTable; break;
		default:
			assert(0 && "section type does not support coalescing by references");
			return 0;
	}
	if (auto pos = table->find(atom); pos != table->end()) {
		*existingAtom = _indirectBindingTable[pos->second];
		return pos->second;
	}
	IndirectBindingSlot slot = static_cast<IndirectBindingSlot>(_indirectBindingTable.size());
	table->try_emplace(atom, slot);
	_indirectBindingTable.push_back(atom);
	*existingAtom = NULL;
	return slot;
}

const char* SymbolTable::indirectName(IndirectBindingSlot slot) const
{
	assert(slot < _indirectBindingTable.size());
	const ld::Atom* target = _indirectBindingTable[slot];
	if (target != NULL)
		return target->name();
	if (auto pos = _byNameReverseTable.find(slot); pos != _byNameReverseTable.end())
		return pos->second.data();
	assert(0);
	return NULL;
}

const ld::Atom* SymbolTable::indirectAtom(IndirectBindingSlot slot) const
{
	assert(slot < _indirectBindingTable.size());
	return _indirectBindingTable[slot];
}

void SymbolTable::removeDeadUndefs(std::vector<const ld::Atom*>& allAtoms, const std::unordered_set<const ld::Atom*>& keep)
{
	std::vector<uint8_t> indirectUsed(_indirectBindingTable.size(), 0);
	for (const ld::Atom* atom : allAtoms) {
		for (auto it = atom->fixupsBegin(); it != atom->fixupsEnd(); ++it) {
			if (it->binding == ld::Fixup::bindingsIndirectlyBound)
				indirectUsed[it->u.bindingIndex] = 1;
		}
	}

	mediocre::FlatSet<const ld::Atom*> removedProxies;
	for (size_t slot = 0; slot < indirectUsed.size(); ++slot) {
		if (indirectUsed[slot])
			continue;
		const ld::Atom* atom = _indirectBindingTable[slot];
		if (atom != nullptr && atom->definition() == ld::Atom::definitionProxy &&
		    keep.count(atom) == 0 && !atom->isAlias()) {
			_indirectBindingTable[slot] = NULL;
			if (auto reverseIt = _byNameReverseTable.find(static_cast<IndirectBindingSlot>(slot)); reverseIt != _byNameReverseTable.end()) {
				_byNameTable.erase(reverseIt->second);
				_byNameReverseTable.erase(reverseIt);
			}
			removedProxies.insert(atom);
		} else if (atom == nullptr) {
			if (auto reverseIt = _byNameReverseTable.find(static_cast<IndirectBindingSlot>(slot)); reverseIt != _byNameReverseTable.end()) {
				_byNameTable.erase(reverseIt->second);
				_byNameReverseTable.erase(reverseIt);
			}
		}
	}

	if (!removedProxies.empty()) {
		std::erase_if(allAtoms, [&removedProxies](const ld::Atom* a) {
			return removedProxies.contains(a);
		});
	}
}

void SymbolTable::printStatistics()
{
	size_t mem = _byNameTable.memoryBytes() + _byNameReverseTable.memoryBytes() +
	             _cstringTable.memoryBytes() + _utf16Table.memoryBytes() +
	             _literal4Table.memoryBytes() + _literal8Table.memoryBytes() +
	             _literal16Table.memoryBytes() + _nonLazyPointerTable.memoryBytes() +
	             _threadPointerTable.memoryBytes() + _cfStringTable.memoryBytes() +
	             _objc2ClassRefTable.memoryBytes() + _pointerToCStringTable.memoryBytes() +
	             _arena.bytesAllocated();
	std::fprintf(stderr, "indirect table size: %lu\n", _indirectBindingTable.size());
	std::fprintf(stderr, "by-name table size: %lu\n", _byNameTable.size());
	std::fprintf(stderr, "symbol tables memory: %.2f MiB\n", static_cast<double>(mem) / (1024.0 * 1024.0));
}

} // namespace tool
} // namespace ld
