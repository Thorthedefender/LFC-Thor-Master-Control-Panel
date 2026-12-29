#include "../native/windows/api/report_view.hpp"
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
using namespace lfc::owner;
int main(int argc,char** argv){
    try {
        if(argc!=2)throw std::invalid_argument("Fixture required");
        std::ifstream input(argv[1]);
        std::string raw((std::istreambuf_iterator<char>(input)),{});
        if(!input||raw.size()>16384)throw std::invalid_argument("Fixture invalid");
        std::cout<<registered_reports_text(parse_json(raw),"11111111-1111-4111-8111-111111111111",1000);
        return 0;
    } catch(...) {return 2;}
}
