@echo off
cl /nologo /O2 /EHsc siv_poc.cpp /link advapi32.lib psapi.lib
