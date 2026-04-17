#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/mman.h>
#include <libelf.h>
#include <gelf.h>
#include <stdio.h>
#include <sodium.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static const uint64_t CERT_VALIDITY_SECONDS = 365ULL * 24 * 60 * 60;

typedef struct {
    char author[32];
    uint64_t timestamp;
    uint64_t expiration_date;
    uint64_t pubkey_id;
    unsigned char signature[crypto_sign_BYTES];
} __attribute__((packed)) elf_signature;

typedef struct {
    char author[32];
    uint64_t timestamp;
    uint64_t expiration_date;
    uint64_t pubkey_id;
    unsigned char secretkey[crypto_sign_SECRETKEYBYTES];
} __attribute__((packed)) certificate;

void print_time(uint64_t timestamp) {
    time_t raw_time = (time_t) timestamp;
    char timeString[20];
    const struct tm *time_info = localtime(&raw_time);
    if (time_info == NULL) {
        puts("Error converting the time");
        return;
    }

    strftime(timeString, sizeof(timeString), "%d-%m-%Y", time_info);
    printf("%s\n", timeString);
}

void write_file(const char *path, const unsigned char *data, const size_t size) {
    FILE *f = fopen(path, "wb");
    fwrite(data, size, 1, f);
    fclose(f);
}

int ensure_directory_exists(const char *path) {
    struct stat st = {0};

    if (stat(path, &st) == -1) {
        if (mkdir(path, 0700) == -1) {
            perror("Error creating directory");
            return -1;
        }
    } else {
        if (!S_ISDIR(st.st_mode)) {
            fprintf(stderr, "Error: %s exists but is not a directory!\n", path);
            return -1;
        }
    }
    return 0;
}

void create_cert() {
    certificate cert = {0};
    printf("Enter author: ");
    if (fgets(cert.author, sizeof(cert.author), stdin)) {
        cert.author[strcspn(cert.author, "\n")] = 0;
    }

    unsigned char pubkey[crypto_sign_PUBLICKEYBYTES];
    crypto_sign_keypair(pubkey, cert.secretkey);

    cert.timestamp = (uint64_t) time(NULL);
    cert.expiration_date = cert.timestamp + CERT_VALIDITY_SECONDS;

    unsigned char hash[crypto_generichash_BYTES];
    crypto_generichash(hash, sizeof(hash), pubkey, sizeof(pubkey), NULL, 0);
    memcpy(&cert.pubkey_id, hash, sizeof(uint64_t));

    printf("Author: %s\n", cert.author);
    printf("Timestamp: ");
    print_time(cert.timestamp);
    printf("Valid until: ");
    print_time(cert.expiration_date);
    printf("Public key ID: %lu\n", cert.pubkey_id);
    printf("Private key: ");
    for (int i = 0; i < crypto_sign_SECRETKEYBYTES; i++) {
        printf("%02x", cert.secretkey[i]);
    }
    printf("\n");

    char cert_file_name[48];
    snprintf(cert_file_name, sizeof(cert_file_name), "%s.cert", cert.author);
    write_file(cert_file_name, (const unsigned char *) &cert, sizeof(certificate));

    char full_path[128];
    char pk_file_name[64];
    snprintf(pk_file_name, sizeof(pk_file_name), "%lu.pkey", cert.pubkey_id);
    snprintf(full_path, sizeof(full_path), "./.public_keys/%s", pk_file_name);
    ensure_directory_exists("./.public_keys");
    write_file(full_path, pubkey, sizeof(pubkey));

    printf("Certificate created\n");
}

void read_manifest(const char *manifest_path, certificate *m) {
    FILE *f = fopen(manifest_path, "rb");
    fread(m, sizeof(certificate), 1, f);
    fclose(f);
}

void fill_signature(const char *filepath, certificate *m) {
    /*
     * Read the entire file without the signature buffer
     */
    int fd = open(filepath, O_RDWR);
    if (fd < 0) {
        perror("Failed to open the file");
        return;
    }
    elf_version(EV_CURRENT);
    Elf *elf = elf_begin(fd, ELF_C_READ, NULL);
    if (!elf) {
        perror("elf_begin");
    }

    Elf_Scn *scn = NULL;
    GElf_Shdr shdr;
    size_t shstrndx;
    elf_getshdrstrndx(elf, &shstrndx);

    uint64_t sig_offset = 0;
    size_t sig_size = 0;
    while ((scn = elf_nextscn(elf, scn)) != NULL) {
        gelf_getshdr(scn, &shdr);
        char *name = elf_strptr(elf, shstrndx, shdr.sh_name);
        if (strcmp(name, ".signature") == 0) {
            sig_offset = shdr.sh_offset;
            sig_size = shdr.sh_size;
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
    unsigned char *ptr = mmap(NULL, st.st_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);

    elf_signature *sig_in_file = (elf_signature *) (ptr + sig_offset);

    memset(sig_in_file->signature, 0, crypto_sign_BYTES);
    unsigned char temp_sig[crypto_sign_BYTES];

    if (crypto_sign_detached(temp_sig, NULL, ptr, st.st_size, m->secretkey) != 0) {
        fprintf(stderr, "Error while signing!\n");
    }

    memcpy(sig_in_file->signature, temp_sig, crypto_sign_BYTES);

    msync(ptr, st.st_size, MS_SYNC);
    munmap(ptr, st.st_size);
    elf_end(elf);
    close(fd);

    printf("Signature baked in at offset: 0x%lx\n", sig_offset);
}

void sign_elf(const char *filepath, const char *manifest_path) {
    certificate m = {0};
    read_manifest(manifest_path, &m);

    elf_signature sig = {0};
    strncpy(sig.author, m.author, sizeof(sig.author) - 1);
    sig.timestamp = (uint64_t) time(NULL);
    sig.expiration_date = m.expiration_date;
    sig.pubkey_id = m.pubkey_id;

    char sig_file_name[128];
    snprintf(sig_file_name, sizeof(sig_file_name), "%s.sig", filepath);
    write_file(sig_file_name, (const unsigned char *) &sig, sizeof(elf_signature));

    printf("Author: %s\n", sig.author);
    printf("Timestamp: ");
    print_time(m.timestamp);
    printf("Valid until: ");
    print_time(m.expiration_date);
    printf("Public key ID: %lu\n", sig.pubkey_id);

    /*
     * Bake signature into the file
     */
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "objcopy --add-section .signature=%s --set-section-flags .signature=readonly %s %s_signed",
             sig_file_name, filepath, filepath);
    system(cmd);

    char rm_sigfile[256];
    snprintf(rm_sigfile, sizeof(rm_sigfile), "rm %s", sig_file_name);
    system(rm_sigfile);

    /*
     * Sign file
     */
    char signed_file_name[128];
    snprintf(signed_file_name, sizeof(signed_file_name), "%s_signed", filepath);
    fill_signature(signed_file_name, &m);

    printf("ELF signed\n");
}

int main(int argc, char *argv[]) {
    if (sodium_init() == -1) { return -1; }

    if (argc == 3 && strcmp(argv[1], "make") == 0 && strcmp(argv[2], "cert") == 0) {
        create_cert();
        return 0;
    } else if (argc == 4 && strcmp(argv[1], "sign") == 0 && strcmp(argv[2], "cert") != 0) {
        sign_elf(argv[2], argv[3]);
        return 0;
    }
    printf("Usage: signtool <make / sign> <cert / filepath> <certificate>");

    return 0;
}
