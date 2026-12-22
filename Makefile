CC      ?= gcc
CFLAGS  ?= -O3 -Wall -Wextra
LDLIBS  = -lcrypto -lm
# RELIC install prefix (same build for PB-SDVSS and the pairing-based baselines)
RELIC   ?= $(HOME)/relic_install
RELIC_FLAGS = -I$(RELIC)/include -L$(RELIC)/lib -Wl,-rpath,$(RELIC)/lib -lrelic -lgmp -lm

SINGLE = PBSDVSS/pbsdvss_ao
MULTI  = PBSDVSSMulticore/pbsdvss_ao_multicore
RLC    = PBSDVSSRelic/pbsdvss_ao_relic
BASE   = CAO/main SHARMA/main ZHANG/main

all: $(SINGLE) $(MULTI)

$(SINGLE): PBSDVSS/pbsdvss_ao.c PBSDVSS/pbsdvss_ao_core.h PBSDVSS/h2c_vectors.h
	$(CC) $(CFLAGS) -D COMPILE_FLAGS='"$(CFLAGS)"' $< -o $@ $(LDLIBS)

$(MULTI): PBSDVSSMulticore/pbsdvss_ao_multicore.c PBSDVSS/pbsdvss_ao_core.h
	$(CC) $(CFLAGS) -fopenmp -IPBSDVSS -D COMPILE_FLAGS='"$(CFLAGS) -fopenmp"' $< -o $@ $(LDLIBS)

$(RLC): PBSDVSSRelic/pbsdvss_ao_relic.c
	$(CC) $(CFLAGS) -D COMPILE_FLAGS='"$(CFLAGS)"' $< -o $@ $(RELIC_FLAGS)

$(BASE): %/main: %/main.c
	$(CC) $(CFLAGS) -D COMPILE_FLAGS='"$(CFLAGS)"' $< -o $@ $(RELIC_FLAGS)

relic: $(RLC)
baselines: $(BASE)

test: $(SINGLE)
	./$(SINGLE) --test-only

test-relic: $(RLC)
	./$(RLC) --test-only

# Raspberry Pi 4 benchmark runs. These overwrite the result files in the repository.
bench: $(SINGLE)
	cd PBSDVSS && ./pbsdvss_ao --iterations 1000 --warmup 100 --repetitions 10 --pin-core 0 \
	  --csv pbsdvss_ao_openssl_results_raspberry.csv | tee pbsdvss_ao_openssl_output_raspberry.txt

bench-multicore: $(MULTI)
	cd PBSDVSSMulticore && ./pbsdvss_ao_multicore --iterations 5000 --warmup 500 --repetitions 10 --threads 4 --curve all --pin-cores 0-3 \
	  --csv pbsdvss_ao_multicore_all_curves_raspberry.csv | tee pbsdvss_ao_multicore_all_curves_raspberry.txt

bench-relic: $(RLC)
	cd PBSDVSSRelic && ./pbsdvss_ao_relic --iterations 1000 --warmup 100 --repetitions 10 --pin-core 0 \
	  --csv pbsdvss_ao_relic_results_raspberry.csv | tee pbsdvss_ao_relic_output_raspberry.txt

asan: PBSDVSS/pbsdvss_ao.c PBSDVSS/pbsdvss_ao_core.h PBSDVSS/h2c_vectors.h
	$(CC) -O1 -g -fsanitize=address,undefined -Wall -Wextra PBSDVSS/pbsdvss_ao.c -o PBSDVSS/pbsdvss_ao_asan $(LDLIBS)
	./PBSDVSS/pbsdvss_ao_asan --test-sessions 5 --iterations 20 --warmup 5 --repetitions 2

clean:
	rm -f $(SINGLE) PBSDVSS/pbsdvss_ao_asan $(MULTI) $(RLC) $(BASE)

.PHONY: all relic baselines test test-relic bench bench-multicore bench-relic asan clean
