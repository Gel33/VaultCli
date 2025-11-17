CXX := g++
CXXFLAGS := -std=c++17 -O2 -Wall -Wextra -pedantic
LDFLAGS := -lssl -lcrypto

SRCS := main.cpp crypto.cpp vault.cpp cli.cpp logging.cpp secure_string.cpp
OBJS := $(SRCS:.cpp=.o)

all: vaultcli

vaultcli: $(OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $(OBJS) $(LDFLAGS)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) vaultcli
