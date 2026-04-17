#include <sodium.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <gelf.h>
#include <libelf.h>
#include <string.h>
#include <unistd.h>
#include <time.h>

typedef struct {
    char author[32];
    uint64_t timestamp;
    uint64_t expiration_date;
    uint64_t pubkey_id;
    unsigned char signature[crypto_sign_BYTES];
} __attribute__((packed)) elf_signature;

void print_time(uint64_t timestamp) {
    time_t raw_time = (time_t)timestamp;
    char timeString[20];
    const struct tm *time_info = localtime(&raw_time);
    if (time_info == NULL) {
        puts("Error converting the time");
        return;
    }

    strftime(timeString, sizeof(timeString), "%d-%m-%Y", time_info);
    printf("%s\n", timeString);
}

void verify_signature(const char *filepath) {
    int fd = open(filepath, O_RDONLY);
    if (fd < 0) {
        perror("Failed to open the file");
        return;
    }

    elf_version(EV_CURRENT);
    Elf *elf = elf_begin(fd, ELF_C_READ, NULL);
    if (!elf) {
        fprintf(stderr, "elf_begin failed\n");
        close(fd);
        return;
    }

    Elf_Scn *scn = NULL;
    GElf_Shdr shdr;
    size_t shstrndx;
    elf_getshdrstrndx(elf, &shstrndx);

    uint64_t sig_offset = 0;
    while ((scn = elf_nextscn(elf, scn)) != NULL) {
        gelf_getshdr(scn, &shdr);
        char *name = elf_strptr(elf, shstrndx, shdr.sh_name);
        if (strcmp(name, ".signature") == 0) {
            sig_offset = shdr.sh_offset;
            break;
        }
    }

    if (sig_offset == 0) {
        fprintf(stderr, "No .signature section found!\n");
        elf_end(elf);
        close(fd);
        return;
    }

    struct stat st;
    fstat(fd, &st);
    unsigned char *ptr = mmap(NULL, st.st_size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        elf_end(elf);
        close(fd);
        return;
    }

    elf_signature *sig_in_file = (elf_signature *) (ptr + sig_offset);

    unsigned char sig_to_check[crypto_sign_BYTES];
    memcpy(sig_to_check, sig_in_file->signature, crypto_sign_BYTES);
    
    if (sig_in_file->expiration_date < (uint64_t) time(NULL)) {
        printf("Signature expired at: ");
        print_time(sig_in_file->expiration_date);
        munmap(ptr, st.st_size);
        elf_end(elf);
        close(fd);
        return;
    }

    unsigned char pubkey[crypto_sign_PUBLICKEYBYTES];
    char pk_path[128];
    snprintf(pk_path, sizeof(pk_path), "./.public_keys/%lu.pkey", sig_in_file->pubkey_id);

    FILE *fpk = fopen(pk_path, "rb");
    if (!fpk) {
        fprintf(stderr, "Trusted Public Key not found: %s\n", pk_path);
        munmap(ptr, st.st_size);
        elf_end(elf);
        close(fd);
        return;
    }
    fread(pubkey, sizeof(pubkey), 1, fpk);
    fclose(fpk);

    memset(sig_in_file->signature, 0, crypto_sign_BYTES);

    if (crypto_sign_verify_detached(sig_to_check, ptr, st.st_size, pubkey) == 0) {
        printf("Signature is VALID\n");
        printf("author: %s\n", sig_in_file->author);
        printf("timestamp: ");
        print_time(sig_in_file->timestamp);
        printf("expiration_date: ");
        print_time(sig_in_file->expiration_date);
    } else {
        printf("Signature is INVALID\n");
    }

    munmap(ptr, st.st_size);
    elf_end(elf);
    close(fd);
}

int main(int argc, char *argv[]) {
    if (sodium_init() == -1) { return -1; }

    if (argc != 2) {
        printf("Usage: sigverif <path to elf>\n");
        return -1;
    }
    verify_signature(argv[1]);

    return 0;
}
