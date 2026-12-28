#ifndef __CONTAINERS_ABSTRACTION_H__
#define __CONTAINERS_ABSTRACTION_H__

#include <cstring>
#include <map>
#include <memory>
#include <set>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "MediocreRuntime.hpp"

namespace ld {
namespace container_details {

struct CStringHash {
	size_t operator()(const char* s) const noexcept {
		return mediocre::CStringHash{}(s);
	}
};

struct CStringEquals {
	bool operator()(const char* left, const char* right) const noexcept {
		return mediocre::CStringEq{}(left, right);
	}
};

struct CStringCmp {
	bool operator()(const char* left, const char* right) const noexcept {
		return std::strcmp(left, right) < 0;
	}
};

} // namespace container_details

template<typename Val>
using OrderedSet = std::set<Val>;

using CStringOrderedSet = std::set<const char*, container_details::CStringCmp>;

template<typename Key, typename Val>
using OrderedMap = std::map<Key, Val>;

template<typename Val>
using Set = mediocre::FlatSet<Val>;

template<typename Key, typename Val>
using Map = mediocre::FlatMap<Key, Val>;

template<typename Val>
using CStringMap = mediocre::FlatMap<const char*, Val, mediocre::CStringHash, mediocre::CStringEq>;

template<typename Val>
using StringViewMap = mediocre::FlatMap<std::string_view, Val, mediocre::StringViewHash, mediocre::StringViewEq>;

using CStringSet = mediocre::FlatSet<const char*, mediocre::CStringHash, mediocre::CStringEq>;

using StringViewSet = mediocre::FlatSet<std::string_view, mediocre::StringViewHash, mediocre::StringViewEq>;

} // namespace ld

#endif // __CONTAINERS_ABSTRACTION_H__
