#pragma once
#include "presentation.hpp"
namespace lfc::owner::level0 {
struct Selection {std::string action,target,label;Json expected;};
struct Listing {std::string text;std::vector<Selection> options;};
bool promotion_target(std::string_view);
Listing devices(const Json&,std::string_view self);
Listing promotions(const Json&);
Json promotion_before_vector(const Json&);
std::string review_device(const Json&,const Selection&);
std::string review_promotion(const Json&,const Selection&);
}
