ASM = nasm
ASMFLAGS = -f win64

CC = x86_64-w64-mingw32-gcc
CFLAGS = -Wall

TARGET = WorkerProxyExecute.exe
C_SOURCES = WorkerProxyApis.c Main.c
ASM_SRC = ProxyStubs.asm
ASM_OBJ = ProxyStubs.o

all: $(ASM_OBJ)
	$(CC) $(CFLAGS) -o $(TARGET) $(C_SOURCES) $(ASM_OBJ)

$(ASM_OBJ): $(ASM_SRC)
	$(ASM) $(ASMFLAGS) $(ASM_SRC) -o $(ASM_OBJ)