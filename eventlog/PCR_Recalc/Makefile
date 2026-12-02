CC      = gcc
CFLAGS  = -Wall -O2 
LDFLAGS = -lcrypto -lssl

TARGET  = PCR_Recalc 

SRCS    = PCR_Recalc.c 
OBJS    = $(SRCS:.c=.o)

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) -o $@ $^ $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

.PHONY: clean
clean:
	rm -f $(OBJS) $(TARGET)

.PHONY: run
run: $(TARGET)
	./$(TARGET)
