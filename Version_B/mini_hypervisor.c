#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <string.h>
#include <stdint.h>
#include <linux/kvm.h>
#include <pthread.h>

#define GUEST_START_ADDR 0
// Početna adresa za učitavanje gosta

//page i mem size
#define MEM_SIZE_8MB (1u << 23)
#define MEM_SIZE_4MB (1u << 22)
#define MEM_SIZE_2MB (1u << 21)

#define PAGE_SIZE_4KB (1u << 12)
#define PAGE_SIZE_2MB (1u << 21)

// PDE bitovi
#define PDE64_PRESENT (1u << 0)
#define PDE64_RW (1u << 1)
#define PDE64_USER (1u << 2)
#define PDE64_PS (1u << 7)

// CR4 i CR0
#define CR0_PE (1u << 0)
#define CR0_PG (1u << 31)
#define CR4_PAE (1u << 5)

#define EFER_LME (1u << 8)
#define EFER_LMA (1u << 10)

struct vm { //svi deskriptori su smesteni u jednu strukturu
	int kvm_fd; //deskriptor fajla kvm
	int vm_fd; //desriptor za vm
	int vcpu_fd; //deskriptor za procesor
	char *mem; //gde pocinje memorija vm
	size_t mem_size; //velicina memorije vm
    size_t page_size; //velicine stranice u vm
	struct kvm_run *run; //deskriptor za run
	int run_mmap_size; //velicina run
};

struct vm_args{
    size_t memory;
    size_t page;
    char * guest;
};

int kvm_fd = 0;

int init_vm(struct vm *v, size_t mem_size, size_t page_size){
    struct kvm_userspace_memory_region region;

    memset(v, 0, sizeof(*v));
    v->kvm_fd = v->vm_fd = v->vcpu_fd = -1;
    v->mem = MAP_FAILED;
    v->run = MAP_FAILED;
    v->run_mmap_size = 0;
    v->mem_size = mem_size;
    v->page_size = page_size;

    if (kvm_fd == 0){
        v->kvm_fd = open("/dev/kvm", O_RDWR);
        if (v->kvm_fd<0){
            perror("open /dev/kvm");
            return -1;
        }

        int api = ioctl(v->kvm_fd,  KVM_GET_API_VERSION, 0);
        if (api != KVM_API_VERSION){
            printf("KVM API mismatch: kernel=%d headers=%d\n", api, KVM_API_VERSION);
            return -1;
        }

        kvm_fd = v->kvm_fd;
    }
    else{
        v->kvm_fd = kvm_fd;
    }

    v->vm_fd = ioctl(v->kvm_fd, KVM_CREATE_VM, 0);
    if (v->vm_fd < 0) {
		perror("KVM_CREATE_VM");
		return -1;
	}

    v->mem = mmap(NULL, mem_size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (v->mem == MAP_FAILED) {
		perror("mmap mem");
		return -1;
	}

    region.slot = 0;
	region.flags = 0;
	region.guest_phys_addr = 0;
	region.memory_size = v->mem_size;
	region.userspace_addr = (uintptr_t)v->mem;
    if (ioctl(v->vm_fd, KVM_SET_USER_MEMORY_REGION, &region) < 0) {
		perror("KVM_SET_USER_MEMORY_REGION");
        return -1;
	}

    v->vcpu_fd = ioctl(v->vm_fd, KVM_CREATE_VCPU, 0);
    if (v->vcpu_fd < 0) {
		perror("KVM_CREATE_VCPU");
        return -1;
	}

	v->run_mmap_size = ioctl(v->kvm_fd, KVM_GET_VCPU_MMAP_SIZE, 0);
    if (v->run_mmap_size <= 0) {
		perror("KVM_GET_VCPU_MMAP_SIZE");
		return -1;
	}

	v->run = mmap(NULL, v->run_mmap_size, PROT_READ | PROT_WRITE,
			     MAP_SHARED, v->vcpu_fd, 0);
	if (v->run == MAP_FAILED) {
		perror("mmap kvm_run");
		return -1;
	}

	return 0;
}

void destroy_vm(struct vm *v){
    if (v->run && v->run != MAP_FAILED) {
		munmap(v->run, (size_t)v->run_mmap_size);
		v->run = MAP_FAILED;
	}

    if(v->mem && v->mem != MAP_FAILED) {
		munmap(v->mem, v->mem_size);
		v->mem = MAP_FAILED;
	}

    if (v->vcpu_fd >= 0) {
		close(v->vcpu_fd);
		v->vcpu_fd = -1;
	}

    if (v->vm_fd >= 0) {
		close(v->vm_fd);
		v->vm_fd = -1;
	}
}

static void setup_segments_64(struct kvm_sregs *sregs){
	struct kvm_segment code = {
		.base = 0,
		.limit = 0xffffffff, //ako je g=0 onda je limit u bajtovima, a ako je g=1 onda je limit u stranicama (4kb)
		.present = 1, // Prisutan ili učitan u memoriji
		.type = 11, // Code: execute, read, accessed
		.dpl = 0, // Descriptor Privilage Level: 0 (0, 1, 2, 3)
		.db = 0, // Default size - ima vrednost 0 u long modu
		.s = 1, // Code/data tip segmenta
		.l = 1, // Long mode - 1
		.g = 1, // 4KB granularnost
	};
	struct kvm_segment data = code;
	data.type = 3; // Data: read, write, accessed
	data.l = 0; //za data segment mora da bude l jer se ne koristi mnogo u long mode-u
	// data.selector = 0x10; // Data segment selector

	sregs->cs = code;
	sregs->ds = sregs->es = sregs->fs = sregs->gs = sregs->ss = data;
}

void setup_long_mode(struct vm * v, struct kvm_sregs *sregs){
	uint64_t page = 0;
	uint64_t pml4_addr = 0x1000; //pml4 = level 4
	uint64_t *pml4 = (void*)(v->mem + pml4_addr);

	uint64_t pdpt_addr = 0x2000; //pdpt = level 3
	uint64_t *pdpt = (void*)(v->mem + pdpt_addr);

	uint64_t pd_addr = 0x3000; //pd = level 2
	uint64_t *pd = (void*)(v->mem + pd_addr);

	pml4[0] = PDE64_PRESENT | PDE64_RW | PDE64_USER | pdpt_addr;
	pdpt[0] = PDE64_PRESENT | PDE64_RW | PDE64_USER | pd_addr;
	//uvek se koriste samo prvi ulazi ovih tabela jer nije dovoljna dodeljena memorija vm

	uint64_t pd_number = v->mem_size / PAGE_SIZE_2MB;
	uint64_t pt_number = PAGE_SIZE_2MB / v->page_size;
	uint64_t stack_addr = 0x4000;

	if (v->page_size == PAGE_SIZE_2MB){
		for (uint64_t i = 0; i < pd_number; i++){
			pd[i] = page | PDE64_PRESENT | PDE64_RW | PDE64_USER | PDE64_PS; 
			page += PAGE_SIZE_2MB;
		}
	}
	else{
		page = 0x5000;

		pd[0] = PDE64_PRESENT | PDE64_RW | PDE64_USER | page;
		uint64_t *pt = (void*)(v->mem + page);
		page += 0x1000;

		pt[0] = GUEST_START_ADDR | PDE64_PRESENT | PDE64_RW | PDE64_USER; 

		for (uint64_t j = 1; j < pt_number-1 && page < v->mem_size; j++){
			pt[j] = page | PDE64_PRESENT | PDE64_RW | PDE64_USER; 
			page += PAGE_SIZE_4KB;
		}

		pt[511] = stack_addr | PDE64_PRESENT | PDE64_RW | PDE64_USER; 

		for (uint64_t i = 1; i<pd_number; i++){
			pd[i] = PDE64_PRESENT | PDE64_RW | PDE64_USER | page;
			uint64_t *pt = (void*)(v->mem + page);
			page += 0x1000;

			for (uint64_t j = 1; j < pt_number && page < v->mem_size; j++){
				pt[j] = page | PDE64_PRESENT | PDE64_RW | PDE64_USER; 
				page += PAGE_SIZE_4KB;
			}
		}
	}

	//inicijalizacija segmenata
	sregs->cr3 = pml4_addr;
	sregs->cr4 = CR4_PAE;
	sregs->cr0 = CR0_PE | CR0_PG;
	sregs->efer = EFER_LME | EFER_LMA;
	
	setup_segments_64(sregs);
}

int load_guest_image(struct vm *v, const char * image_path, uint64_t load_addr){
	
	char guest_path[50] = "../Guest/";
	FILE * f = fopen(strcat(guest_path, image_path), "rb");
    if (!f) {
		perror("Failed to open guest image");
		return -1;
	}

    if (fseek(f, 0, SEEK_END) < 0) {
		perror("Failed to seek to end of guest image");
		fclose(f);
		return -1;
	}

    long fsz = ftell(f);
	if (fsz < 0) {
		perror("Failed to get size of guest image");
		fclose(f);
		return -1;
	}
	rewind(f);

    if((uint64_t)fsz > v->mem_size - load_addr) {
		printf("Guest image is too large for the VM memory\n");
		fclose(f);
		return -1;
	}

    if (fread((uint8_t*)v->mem + load_addr, 1, (size_t)fsz, f) != (size_t)fsz) {
		perror("Failed to read guest image");
		fclose(f);
		return -1;
	}
	fclose(f);

	return 0;
}


int start_vm(size_t memory, size_t page, char * guest){
    struct vm v;
	struct kvm_sregs sregs;
	struct kvm_regs regs;
	int stop = 0;
	int ret = 0;
	FILE* img;

    //inicijalizacija vm
    if (init_vm(&v,memory, page)){
        printf("Failed to init VM\n");
        return 1;
    }

    //dohvatanje registara SREGS
    if (ioctl(v.vcpu_fd, KVM_GET_SREGS, &sregs) < 0) {
		perror("KVM_GET_SREGS");
		destroy_vm(&v);
		return 1;
	}

    //stranicenje
    setup_long_mode(&v, &sregs);

    //inicijalizacija sregs
    if (ioctl(v.vcpu_fd, KVM_SET_SREGS, &sregs) < 0) {
		perror("KVM_SET_SREGS");
		destroy_vm(&v);
		return 1;
	}

    //ucitavanje programa gosta
    if (load_guest_image(&v, guest, GUEST_START_ADDR) < 0) {
		printf("Failed to load guest image\n");
		destroy_vm(&v);
		return 1;
	}

    //inciijalizacija registara
    memset(&regs, 0, sizeof(regs));
	regs.rflags = 0x2;

    //inicijalizacija pc i sp
    regs.rip = GUEST_START_ADDR; 
	regs.rsp = 2 << 20; 

    if (ioctl(v.vcpu_fd, KVM_SET_REGS, &regs) < 0) {
		perror("KVM_SET_REGS");
		return 1;
	}

	printf("pokrenula se vm\n");

    while(stop == 0) {
		ret = ioctl(v.vcpu_fd, KVM_RUN, 0);
		if (ret == -1) {
			printf("KVM_RUN failed\n");
			destroy_vm(&v);
			return 1;
		}

		switch (v.run->exit_reason) {
			case KVM_EXIT_IO:
				if (v.run->io.direction == KVM_EXIT_IO_OUT && v.run->io.port == 0xE9) {
					// printf("doslo je do out instrukcija\n");
					char *p = (char *)v.run;
					printf("%c", *(p + v.run->io.data_offset));
				}
                else if (v.run->io.direction == KVM_EXIT_IO_IN && v.run->io.port == 0xE9) { 
                    char data;
					scanf("%c", &data);
                    char *data_in = (((char*)v.run)+ v.run->io.data_offset);
                    // Napomena: U x86 podaci se smeštaju u memoriji po little endian poretku.
                    *data_in = data;
                }
				continue;
			case KVM_EXIT_HLT:
				printf("KVM_EXIT_HLT\n");
				stop = 1;
				break;
			case KVM_EXIT_SHUTDOWN:
				printf("Shutdown\n");
				stop = 1;
				break;
			default:
				printf("Default - exit reason: %d\n", v.run->exit_reason);
				break;
    	}
  	}

	destroy_vm(&v);
}

void * thread_vm(void * arg){
    struct vm_args* args = (struct vm_args*) arg;
    start_vm(args->memory, args->page, args->guest);
    return 0;
}

int main(int argc, char* argv[])
{
    if (argc < 7) {
    	printf("The program requires at least seven arguments\n");
		printf("Passed %d arguments.\n", argc);
    	return 1;
  	}

    size_t page = 0;
    size_t memory = 0;
    char* guest = 0; //ovo samo da se menja za verziju 2 i niti

    char* guests[10];
    int num_guests = 0;
    int started_loading_guests = 0;

    //parsing the arguments
    for (int i = 0; i<argc;i++){
        printf("%s\n", argv[i]);
        if (argv[i][0]=='-'){
            if ((!(strcmp(argv[i],"-m")) || !(strcmp(argv[i],"--memory"))) && memory == 0){
                if (started_loading_guests>0){
                    started_loading_guests = 2;
                }
                int m = atoi(argv[++i]);
                if (m == 4){
                    memory = MEM_SIZE_4MB;
                }
                else if (m == 2){
                    memory = MEM_SIZE_2MB;
                }
                else if (m == 8){
                    memory = MEM_SIZE_8MB;
                }
                else{
                    printf("Unspported memory size\n");
                    return 1;
                }
            }
            else if ((!(strcmp(argv[i],"-p")) || !(strcmp(argv[i],"--page"))) && page == 0){
                if (started_loading_guests>0){
                    started_loading_guests = 2;
                }
                int p = atoi(argv[++i]);
                if (p == 4){
                    page = PAGE_SIZE_4KB;
                }
                else if (p == 2){
                    page = PAGE_SIZE_2MB;
                }
                else{
                    printf("Unsupported page size\n");
                    return 1;
                }
            }
            else if ((!(strcmp(argv[i],"-g")) || !(strcmp(argv[i],"--guest"))) && started_loading_guests == 0){
                guest = argv[++i];
                guests[num_guests++] = guest;
                started_loading_guests = 1;
            }
            else{
                printf("Invalid argument format\n");
                return 1;
            }
        }
        else if (started_loading_guests == 1){
            guest = argv[i];
            guests[num_guests++] = guest;
        }
    }

    if (memory == 0 || page == 0|| guest == 0){
        printf("Not all the required parameters were provided\n");
        return 1;
    }

    printf("memory: %ld, page: %ld, guest %s num %d\n", memory, page, guest, num_guests);

    pthread_t *threads = malloc(sizeof(pthread_t)*10);

    for (int i = 0; i<num_guests;i++){
        
        struct vm_args* args = (struct vm_args *) malloc(sizeof(struct vm_args));
        args->memory = memory;
        args->page = page;
        args->guest = guests[i];

        if (pthread_create(&threads[i], 0, thread_vm, (void*)args)){
            perror("pthread_create");
            return 1;
        }
    }

    for (int i = 0; i<num_guests;i++){
        pthread_join(threads[i], 0);
    }

    free(threads);


    if (kvm_fd >= 0) {
		close(kvm_fd);
		kvm_fd = -1;
	}

    return 0;
}
