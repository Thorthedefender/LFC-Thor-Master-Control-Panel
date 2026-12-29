#include "../native/windows/api/presentation.hpp"
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
int main(int argc,char** argv){
    try {
        if(argc!=2)throw std::invalid_argument("Fixture required");
        std::ifstream input(argv[1]);
        std::string raw((std::istreambuf_iterator<char>(input)),{});
        if(!input||raw.size()>16384)throw std::invalid_argument("Fixture invalid");
        std::cout<<lfc::owner::presentation::summary(lfc::owner::parse_json(raw));
        return 0;
    } catch(...) {return 2;}
}
