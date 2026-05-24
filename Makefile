# Makefile for RSA CLI Utility
# For Windows with MinGW/GCC

CXX = g++
CXXFLAGS = -Wall -Wextra -std=c++98 -O2
TARGET = rsa.exe
OBJS = main.o RSA.o VLONG.o

# Default target
all: $(TARGET)

# Link the executable
$(TARGET): $(OBJS)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(OBJS)

# Compile source files
main.o: main.cpp rsa.hpp
	$(CXX) $(CXXFLAGS) -c main.cpp

RSA.o: RSA.CPP RSA.HPP vlong.hpp
	$(CXX) $(CXXFLAGS) -c RSA.CPP -o RSA.o

VLONG.o: VLONG.CPP VLONG.HPP
	$(CXX) $(CXXFLAGS) -c VLONG.CPP -o VLONG.o

# Clean build artifacts
clean:
	del /Q $(OBJS) $(TARGET) 2>nul || true

# Test target
test: $(TARGET)
	$(TARGET) test

.PHONY: all clean test
