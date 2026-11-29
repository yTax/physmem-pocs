#!/bin/sh
g++ -O2 -static -o siv_poc.exe siv_poc.cpp -lpsapi -ladvapi32
g++ -O2 -static -o mock_game.exe mock_game.cpp
g++ -O2 -static -o mock_cheat.exe mock_cheat.cpp -lpsapi -ladvapi32 -lntdll
