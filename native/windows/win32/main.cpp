#include "workspace.hpp"
#include "registered_workspace.hpp"
int WINAPI wWinMain(HINSTANCE instance,HINSTANCE,PWSTR,int){
    bool registered=lfc::owner::has_registered_public_profile();
    for(;;){int result=registered?lfc::owner::run_registered_workspace(instance):lfc::owner::run_workspace(instance);
        if(result==lfc::owner::open_registered_workspace)registered=true;
        else if(result==lfc::owner::open_legacy_workspace)registered=false;
        else return result;}
}
