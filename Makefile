.PHONY: build test sanitize bench demo clean

BUILD_DIR ?= build/release
ASAN_DIR ?= build/asan
NPROC ?= $(shell nproc 2>/dev/null || echo 4)

build:
	cmake -S . -B $(BUILD_DIR) -DCMAKE_BUILD_TYPE=Release
	cmake --build $(BUILD_DIR) -j$(NPROC)

test: build
	ctest --test-dir $(BUILD_DIR) --output-on-failure

sanitize:
	cmake -S . -B $(ASAN_DIR) -DCMAKE_BUILD_TYPE=Debug -DENABLE_SANITIZERS=ON
	cmake --build $(ASAN_DIR) -j$(NPROC)
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
		ctest --test-dir $(ASAN_DIR) --output-on-failure

bench: build
	./$(BUILD_DIR)/lpm_bench

demo: build
	@mkdir -p reports data
	./$(BUILD_DIR)/lpm_cli --generate-sample data/sample.pcap
	./$(BUILD_DIR)/lpm_cli --pcap data/sample.pcap --routes samples/routes.csv --report-dir reports

clean:
	rm -rf build reports data
