@echo off
cl /nologo /O2 /EHsc siv_poc.cpp /link advapi32.lib psapi.lib
cl /nologo /O2 /EHsc mock_game.cpp
cl /nologo /O2 /EHsc mock_cheat.cpp /link advapi32.lib psapi.lib ntdll.lib
