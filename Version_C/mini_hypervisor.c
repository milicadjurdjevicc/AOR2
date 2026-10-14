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
    char* global_files[10];
    char* private_files[10];
    int private_descriptors[10];
    char* private_options[10];
    int num_global_files;
    int num_private_files;
    int id;
};

struct vm_args{
    size_t memory;
    size_t page;
    char * guest;
    char* files[10];
    int num_files;
    int id;
};

int kvm_fd = 0;

int init_vm(struct vm *v, size_t mem_size, size_t page_size, char ** files, int num_files, int id){
    struct kvm_userspace_memory_region region;

    memset(v, 0, sizeof(*v));
    v->kvm_fd = v->vm_fd = v->vcpu_fd = -1;
    v->mem = MAP_FAILED;
    v->run = MAP_FAILED;
    v->run_mmap_size = 0;
    v->mem_size = mem_size;
    v->page_size = page_size;
    v->id = id;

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

    //postavljanje nizova za fajlove
    for (int i = 0; i<num_files;i++){
        v->global_files[i] = files[i];
    }
    v->num_global_files = num_files;
    v->num_private_files = 0;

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

    for (int i=0; i<v->num_private_files;i++){
        if (v->private_descriptors[i]){
            close(v->private_descriptors[i]);
        }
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

int open_file(char *filename, char* options, struct vm *v){
    int read= 0, write = 0;
    //prvo pronadji da li je taj fajl vec otvoren privatno
    char id_str[12];
    char name[10];
    char ext[5];
    sprintf(id_str, "%d", v->id);
    int dot = 0;
    for (int i = 0; i<strlen(filename);i++){
        if (filename[i] =='.'){
            dot = i;
            ext[dot-i] = filename[i];
        }
        else if (!dot){
            name[i] = filename[i];
        }
        else{
            ext[i-dot] = filename[i];   
        }
    }
    name[dot] = '\0';
    ext[strlen(filename)-dot] = '\0';
    char private_filename[16];
    private_filename[0] = '\0';
    strcat(private_filename,name);
    strcat(private_filename,id_str);
    strcat(private_filename,ext);
    for (int i = 0; i<v->num_private_files;i++){
        if (!(strcmp(v->private_files[i], private_filename)) && v->private_descriptors[i]>=0){
            printf("This file is already open\n");
            return -1;
        }
    }
    if (options[0] == 'r' || (options[1] && options[1]=='r')){
        read = 1;
    }
    if (options[0] == 'w' || (options[1] && options[1]=='w')){
        write = 1;
    }
    if (write){
        //prvo se proverava u privatni, izmenjenim fajlovima (ako je zapamceno u nizu da je vec otvaran za pisanje)
        for(int i=0; i<v->num_private_files;i++){
            if (!strcmp(v->private_files[i], private_filename)){
                if (read) {
                    v->private_descriptors[i] = open(private_filename, O_RDWR | O_CREAT, 0666);
                }
                else{
                    v->private_descriptors[i] = open(private_filename, O_WRONLY | O_CREAT, 0666);
                }
                if ((v->private_descriptors[i])<0){
                    printf("Unable to open private file for writing\n");
                    return -1;
                }
                if (read) v->private_options[i] = "wr";
                else v->private_options[i] = "w";
                return v->private_descriptors[i];
            }
        }
        //ako se nije vec otvarao, pravi se novi
        if (read) {
            v->private_descriptors[v->num_private_files] = open(private_filename, O_RDWR | O_CREAT, 0666);
        }
        else{
            v->private_descriptors[v->num_private_files] = open(private_filename, O_WRONLY | O_CREAT, 0666);
        }
        if ((v->private_descriptors[v->num_private_files])<0){
            printf("Unable to open private file for writing\n");
            return -1;
        }
        if (read) v->private_options[v->num_private_files] = "wr";
        else v->private_options[v->num_private_files] = "w";
        v->private_files[v->num_private_files] = private_filename; 
        v->num_private_files++;
        return v->private_descriptors[v->num_private_files-1];
    }
    else if (read){
        //prvo se proverava u privatni, izmenjenim fajlovima
        for(int i=0; i<v->num_private_files;i++){
            if (!(strcmp(v->private_files[i], private_filename))){
                v->private_descriptors[i] = open(private_filename, O_RDONLY, 0);
                if (!(v->private_descriptors[i])){
                    printf("Unable to open private file for reading\n");
                    return -1;
                }
                v->private_options[i] = "r";
                return v->private_descriptors[i];
            }
        }
        //tek ako nema izmenjenih trazi se u globalnim
        for(int i=0; i<v->num_global_files;i++){
            if (!(strcmp(v->global_files[i], filename))){
                //ovde cemo kao privatni deskriptor otvoriti globalni fajl za citanje
                v->private_descriptors[v->num_private_files] = open(filename, O_RDONLY | O_CREAT, 0666);
                if (!(v->private_descriptors[v->num_private_files])){
                    printf("Unable to open private file for reading\n");
                    return -1;
                }
                v->private_files [v->num_private_files]= private_filename;
                v->private_options[v->num_private_files] = "r";
                v->num_private_files++;
                return v->private_descriptors[v->num_private_files-1];
            }
        }
        //ako nema ni tu, nije moguce citanje ovog fajla
        printf("Not allowed to read this file\n");
        return -1;
    }
    
    return -2;
}

int read_file(int fd, char*addr, int count, struct vm * v){
    //prvo gledamo u privantim fajlovima da li odatle dosao deskriptor za citanje
    // printf("fread(%d, addr, %d)\n", fd, count);
    for (int i = 0; i<v->num_private_files;i++){
        if (v->private_descriptors[i] == fd){
            if (v->private_options[i][0] == 'r' || v->private_options[i][1]&& v->private_options[i][1] == 'r'){
                //ovde se zapravo radi sta treba
                int ret = read(fd, addr, count*sizeof(char));
                // printf("procitao je %d bajtova\n", ret);
                if (ret<0){
                    printf("Error while reading\n");
                }
                addr[ret] = '\0';
                // printf("%s\n", addr);
                return ret;
            }
            else {
                printf("This file is not open for reading\n");
                return -1;
            }
        }
    }
    printf("This is not an open file descriptor\n");
    return -1;
}

int write_file(int fd, char*addr, struct vm* v){
    //da izvrsim proveru da li taj deskriptor postoji za pisanje
    for (int i = 0; i<v->num_private_files;i++){
        if (v->private_descriptors[i] == fd){
            if (v->private_options[i][0] == 'w'){
                //ovde se zapravo radi sta treba
                int ret = write(fd, addr, sizeof(char)*strlen(addr));
                if (ret<0){
                    printf("Error while writing\n");
                }
                return ret;
            }
            else {
                printf("This file is not open for writing\n");
                return -1;
            }
        }
    }
    printf("This is not an open file descriptor\n");
    return -1;
}

int close_file(int fd, struct vm *v){
    for (int i = 0; i<v->num_private_files;i++){
        if (v->private_descriptors[i] == fd){
            close(fd);
            v->private_descriptors[i] = -1;
            return 0;
        }
    }
    printf("This is not an open file\n");
    return -1;
}

int start_vm(size_t memory, size_t page, char * guest, char ** files, int num_files, int id){
    struct vm v;
	struct kvm_sregs sregs;
	struct kvm_regs regs;
	int stop = 0;
	FILE* img;

    //inicijalizacija vm
    if (init_vm(&v,memory, page, files, num_files, id)){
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

    char file_op[5];
    char open_options[4];
    char open_file_name[30];

    int fd = 0;
    int read_count = 0;
    int read_ret_counter = 0;
    char * addr = 0;

    char* write_text = malloc(sizeof(char));

    int counter = 0;
    int stage_counter = 0;
    int r= 0;

    int ret = 0;
    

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
					char *p = (char *)v.run;
					printf("%c", *(p + v.run->io.data_offset));
				}
                else if (v.run->io.direction == KVM_EXIT_IO_IN && v.run->io.port == 0xE9) { 
                    char data;
					scanf("%c", &data);
                    char *data_in = (((char*)v.run)+ v.run->io.data_offset);
                    *data_in = data;
                }
                //sada citamo iz porta 0x278 za rad sa fajlovima
                else if (v.run->io.direction == KVM_EXIT_IO_IN && v.run->io.port == 0x0278) { 
                    int *data_in = (int*)((char*)v.run+ v.run->io.data_offset);
                    if (!(strcmp(file_op, "open"))){
                        *data_in = fd;
                    }
                    else if (!(strcmp(file_op, "write"))){
                        *data_in = r;
                    }
                    else if (!(strcmp(file_op, "read"))){
                        if (addr){
                            char * data_in_char = (((char*)v.run)+ v.run->io.data_offset);
                            *data_in_char = addr[read_ret_counter];
                            if (addr[read_ret_counter]){
                                read_ret_counter++;
                            }
                            else{
                                read_ret_counter = 0;
                                free(addr);
                                addr = 0;
                            }
                            continue;
                        }
                        // printf("vraca mu se broj bajtova: %d\n", r);
                        *data_in = r;
                    }
                    else if (!(strcmp(file_op, "close"))){
                        *data_in = r;
                    }
                    fd = 0;
                    file_op[0]='\0';
                }
                else if (v.run->io.direction == KVM_EXIT_IO_OUT && v.run->io.port == 0x0278) {
					char *c_addr = (char*) v.run;
                    char c = *(c_addr + v.run->io.data_offset);
                    if (c=='*'){
                        if (stage_counter==0){
                            file_op[counter] = '\0';
                        }
                        stage_counter++;
                        counter = 0;
                        //nalazenje kraja komande za otvaranje
                        if (!(strcmp(file_op, "open")) && stage_counter == 3){
                            fd = open_file(open_file_name, open_options, &v);
                            counter = stage_counter = 0;
                            open_file_name[0] = open_options[0] = '\0';
                        }
                        else if (!(strcmp(file_op, "read")) && stage_counter == 3){
                            addr = malloc(read_count);
                            r = read_file(fd, addr, read_count, &v);
                            // printf("posle poziva funkcije ret je : %d\n", r);
                            counter = stage_counter = 0;
                            fd = read_count = 0;
                        }
                        else if (!(strcmp(file_op, "write")) && stage_counter == 3){
                            r = write_file(fd, write_text, &v);
                            fd = counter = stage_counter = 0;
                            write_text = realloc(write_text, 1);
                        }
                        else if (!(strcmp(file_op, "close")) && stage_counter == 2){
                            int r = close_file(fd, &v);
                            fd = counter = stage_counter = 0;
                        }
                    }
                    else if (stage_counter == 0){
                        file_op[counter++] = c;
                    }
                    else{
                        if (!strcmp(file_op, "open")){
                            //ucitavanje parametara za open
                            if(stage_counter == 1){
                                open_file_name[counter++] = c;
                                open_file_name[counter] = '\0';
                            }
                            else if (stage_counter == 2){
                                open_options[counter++] = c;
                                open_options[counter] = '\0';
                            }
                        }
                        else if (!strcmp(file_op, "read")){
                            //ucitavanje parametara za read
                            if (stage_counter == 1){
                                fd = *((int*)((char*)v.run+ v.run->io.data_offset));
                            }
                            else if (stage_counter == 2){
                                read_count = *((int*)((char*)v.run+ v.run->io.data_offset));
                            }
                        }
                        else if (!strcmp(file_op, "write")){
                            if (stage_counter == 1){
                                fd = *((int*)((char*)v.run+ v.run->io.data_offset));
                            }
                            if (stage_counter==2){
                                write_text = realloc(write_text, sizeof(char)*(counter+2));
                                write_text[counter++] = c;
                                write_text[counter] = '\0';
                            }
                        }
                        else if (!strcmp(file_op, "close")){
                             if (stage_counter == 1){
                                fd = *((int*)((char*)v.run+ v.run->io.data_offset));
                            }
                        }
                    }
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

    free(write_text);
	destroy_vm(&v);
}

void * thread_vm(void * arg){
    struct vm_args* args = (struct vm_args*) arg;
    printf("Thread vm je procitao gosta: %s\n", args->guest);
    start_vm(args->memory, args->page, args->guest, args->files, args->num_files, args->id);
    free(args);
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
    char* guest = 0;
    char * file;

    char* guests[10];
    int num_guests = 0;
    int started_loading_guests = 0;

    char* files[10];
    int num_files = 0;
    int started_loading_files = 0;

    //parsing the arguments
    for (int i = 1; i<argc;i++){
        if (argv[i][0]=='-'){
            if ((!(strcmp(argv[i],"-m")) || !(strcmp(argv[i],"--memory"))) && memory == 0){
                if (started_loading_guests>0){
                    started_loading_guests = 2;
                }
                if (started_loading_files>0){
                    started_loading_files = 2;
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
                if (started_loading_files>0){
                    started_loading_files = 2;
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
            else if ((!(strcmp(argv[i],"-g")) || !(strcmp(argv[i],"--guest"))) && started_loading_guests==0){
                if (started_loading_files>0){
                    started_loading_files = 2;
                }
                guest = argv[++i];
                guests[num_guests++] = guest;
                started_loading_guests = 1;
            }
            else if ((!(strcmp(argv[i], "-f"))|| !strcmp(argv[i], "--file")) && started_loading_files == 0){
                if (started_loading_guests>0){
                    started_loading_guests = 2;
                }
                file = argv[++i];
                files[num_files++] = file;
                started_loading_files = 1;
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
        else if (started_loading_files == 1){
            file = argv[i];
            files[num_files++] = file;
        }
        else{
            printf("Invalid argument format\n");
            return 1;
        }
    }

    if (memory == 0 || page == 0|| guest == 0){
        printf("Not all the required parameters were provided\n");
        return 1;
    }

    // printf("memory: %ld, page: %ld, guest %s guests %d files %d\n", memory, page, guest, num_guests, num_files);


    pthread_t *threads = malloc(sizeof(pthread_t)*10);

    for (int i = 0; i<num_guests;i++){

        printf("pokrece se : %s\n", guests[i]);
        
        struct vm_args *args = (struct vm_args*)malloc(sizeof(struct vm_args));
        args->memory = memory;
        args->page = page;
        args->guest = guests[i];
        args->num_files = num_files;
        args->id = i;

        for (int i=0;i<num_files;i++){
            args->files[i] = files[i];
        }
        
        if (pthread_create(&threads[i], 0, thread_vm, (void*)args)){
            perror("pthread_create");
            return 1;
        }

        // free(args);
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
