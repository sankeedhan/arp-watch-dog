VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# Compiler and flags
CC = gcc
CFLAGS = -Wall -Wextra -Iinclude -g -DARPWATCHDOG_VERSION=\"$(VERSION)\"
LDFLAGS = -lpcap

# Find OS
OS_ID := $(shell . /etc/os-release && echo $$ID)

# Directories
SRC_DIR = src
INC_DIR = include
BUILD_DIR = build
BIN_DIR = bin

# Target executable
TARGET = $(BIN_DIR)/arpwatchdog

# Source files
SRCS = $(wildcard $(SRC_DIR)/*.c)
OBJS = $(SRCS:$(SRC_DIR)/%.c=$(BUILD_DIR)/%.o)

# Header files (for dependency tracking)
HEADERS = $(wildcard $(INC_DIR)/*.h)

# Default target
all: directories $(TARGET)

# Create necessary directories
directories:
	@mkdir -p $(BUILD_DIR)
	@mkdir -p $(BIN_DIR)

# Link object files to create executable
$(TARGET): $(OBJS)
	$(CC) $(OBJS) -o $@ $(LDFLAGS)
	@echo "Build complete: $(TARGET)"

# Compile source files to object files
$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c $(HEADERS) | check_pcap
	$(CC) $(CFLAGS) -c $< -o $@

# Clean build artifacts
clean:
	rm -rf $(BUILD_DIR) $(BIN_DIR)

# Install (requires sudo) it automatically creates with -D flag
install: $(TARGET)
	install -m 755 $(TARGET) /usr/local/bin/
	install -Dm 644 assets/arpwatchdog.png /usr/local/share/icons/hicolor/256x256/apps/arpwatchdog.png
	install -m 644 arpwatchdog.service /etc/systemd/system/arpwatchdog.service
	systemctl daemon-reload
	systemctl enable --now arpwatchdog.service
	systemctl start arpwatchdog.service
# 	sudo mkdir -p /var/log/arpwatchdog
# 	sudo chown root:root /var/log/arpwatchdog
# 	sudo chmod 750 /var/log/arpwatchdog

# Uninstall
uninstall:
	rm -f /usr/local/bin/arpwatchdog
	rm -f /usr/share/icons/hicolor/256x256/apps/arpwatchdog.png
	-gtk-update-icon-cache /usr/share/icons/hicolor
	systemctl stop --now arpwatchdog.service || true
	systemctl disable --now arpwatchdog.service || true
	systemctl daemon-reload

# Run the program
run: $(TARGET)
	sudo $(TARGET) -i eth0

# Check for pcap.h
check_pcap:
	@if ! pkg-config --exists libpcap; then \
		echo "Error: libpcap headers not found."; \
		if [ "$(OS_ID)" = "ubuntu" ] || [ "$(OS_ID)" = "debian" ]; then \
			echo "Install with: sudo apt install libpcap-dev -y"; \
		elif [ "$(OS_ID)" = "fedora" ] || [ "$(OS_ID)" = "rhel" ]; then \
			echo "Install with: sudo dnf install libpcap-devel"; \
		else \
			echo "Please install the libpcap development package for your distribution."; \
		fi; \
		exit 1; \
	fi

.PHONY: all clean install uninstall run directories check_pcap