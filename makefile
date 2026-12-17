all: client-phase1 client-phase2 client-phase3 client-phase4 client-phase5

client-phase1: client-phase1.cpp
	g++ -g client-phase1.cpp -lssl -lcrypto -pthread -std=c++17 -o client-phase1

client-phase2: client-phase2.cpp
	g++ -g client-phase2.cpp -lssl -lcrypto -pthread -std=c++17 -o client-phase2

client-phase3: client-phase3.cpp checksum.h
	g++ -g client-phase3.cpp -lssl -lcrypto -pthread -std=c++17 -o client-phase3

client-phase4: client-phase4.cpp
	g++ -g client-phase4.cpp -lssl -lcrypto -pthread -std=c++17 -o client-phase4

client-phase5: client-phase5.cpp checksum.h
	g++ -g client-phase5.cpp -lssl -lcrypto -pthread -std=c++17 -o client-phase5

.PHONY: clean

clean:
	rm -f client-phase1
	rm -f client-phase2
	rm -f client-phase3
	rm -f client-phase4
	rm -f client-phase5
	rm -rf output
