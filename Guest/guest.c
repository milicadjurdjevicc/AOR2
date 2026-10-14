
#include <stdint.h>

static void outb(uint16_t port, uint8_t value) {
	asm("outb %0,%1" : : "a" (value), "Nd" (port) : "memory");
}

static void outl(uint16_t port, uint32_t value) {
	asm("outl %0,%1" : : "a" (value), "Nd" (port) : "memory");
}

static void outq(uint16_t port, uint64_t value) {
	uint32_t low  = (uint32_t)value;
    uint32_t high = (uint32_t)(value >> 32);

    asm volatile ("outl %0, %1" : : "a"(high), "Nd"(port));
    asm volatile ("outl %0, %1" : : "a"(low), "Nd"(port));
}

static void outw(uint16_t port, uint16_t value) {
	asm("outw %0,%1" : : "a" (value), "Nd" (port) : "memory");
}


static uint8_t inb(uint16_t port) {
    uint8_t ret;
    asm volatile("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}

static uint32_t inl(uint16_t port) {
    uint32_t ret;
    asm volatile("inl %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}

static void print(char* text){
	for (char* p = text; *p; ++p) 
		outb(0xE9, *p);
}

static uint8_t getchar(){
	return inb(0xE9);
}

static int fopen(char * filename, char * options){
	for (char* p = "open"; *p; ++p) 
		outb(0x0278, *p);
	
	outb(0x0278, '*');

	for (char* p = filename; *p; ++p) 
		outb(0x0278, *p);

	outb(0x0278, '*');

	for (char* p = options; *p; ++p) 
		outb(0x0278, *p);

	outb(0x278, '*');

	return inl(0x0278);
}

static int fread(int fd, char * addr, int count){
	for (char* p = "read"; *p; ++p) 
		outb(0x0278, *p);
	
	outb(0x0278, '*');

	outl(0x0278, (uint32_t) fd);

	outb(0x0278, '*');

	outl(0x0278, (uint32_t) count);

	outb(0x278, '*');

	//ovde se posle ceka sa in na procitano
	for (int i = 0; ;i++){
		char c;
		c = inb((0x0278));
		addr[i] = c;
		if (!c) break;
	}

	return inl(0x278);
}

static int fwrite(int fd, char*addr){
	for (char* p = "write"; *p; ++p) 
		outb(0x0278, *p);
	
	outb(0x0278, '*');

	outl(0x0278, (uint32_t) fd);

	outb(0x0278, '*');

	//salje se slovo po slovo sadrzaja za ispis
	for (char* p = addr; *p; ++p) 
		outb(0x0278, *p);

	outb(0x0278, '*');

	return inl(0x0278);
}

static int fclose(int fd){

	for (char* p = "close"; *p; ++p) 
		outb(0x0278, *p);
	
	outb(0x0278, '*');

	outl(0x0278, (uint32_t) fd);

	outb(0x0278, '*');

	return 0;

}

void
__attribute__((noreturn))
__attribute__((section(".start")))
_start(void) {

	/*
		INSERT CODE BELOW THIS LINE
	*/

	print("Hello world\n");

	
	int fd = fopen("c.txt", "rw");
	if (fd>=0){
		print("ptvorio sam c.txt\n");
		//pravimo write
		char * addr = "nnoviji tekst";
		int ret = fwrite(fd, addr);
		fclose(fd);
	}

	fd = fopen("c.txt", "rw");
	if (fd>0){
		char *addr;
		int ret = fread(fd, addr, 100);
		print("procitao sam ");
		print(addr);
		print("\n");
	}

	// int fd = fopen("a.txt", "r");
	// if (fd>=0){
	// 	print("otvoren a.txt\n");
	// 	char* addr;
	// 	int ret = fread(fd,addr, 10, 1);
	// 	print("procitano: ");
	// 	print(addr);
	// }
	
	// stat = fwrite(fd, addr);
	// stat = fclose(fd);

	/*
		INSERT CODE ABOVE THIS LINE
	*/

	for (;;)
		asm("hlt");
}
