#pragma once
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace lfc::owner {
struct Json;
using Object=std::map<std::string,Json>;
using Array=std::vector<Json>;
struct Json {
    using Value=std::variant<std::nullptr_t,bool,std::int64_t,std::string,Array,Object>;
    Value value;
    template<class T> const T& as() const {return std::get<T>(value);}
};
Json parse_json(std::string_view bytes);
std::string encode_json(const Json&);
}
