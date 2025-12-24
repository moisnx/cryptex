#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#define BUFFER_SIZE 256
#define PASS_LIMIT 50
#define VERSION 0.0.1

void print_usage(char *args[]);
int get_password(char *buf, size_t size, const char *prompt);
void encrypt_mode(char *args[]);
void encrypt_file(FILE *fp, const char *out,
                  unsigned char *salt,
                  unsigned char *key);
void decrypt_mode(char *args[]);
long file_size(FILE *fp);
void generate_salt(unsigned char salt[crypto_pwhash_SALTBYTES]);
void generate_nonce(unsigned char size[crypto_secretbox_NONCEBYTES]);

int main(int argc, char *argv[]) {
  if (argc != 4) {
    print_usage(argv);
    return 1;
  }

  // printf("Filename: %s\n", argv[2]);

  if (sodium_init() == -1) {
    printf("Failed to initialize sodium.\n");
    return 1;
  }

  if (strcmp(argv[1], "encrypt") == 0) {
    encrypt_mode(argv);
    return 0;
  }

  else if (strcmp(argv[1], "decrypt") == 0) {
    decrypt_mode(argv);
    return 0;
  } else {
    print_usage(argv);
    return 1;
  }
}

void print_usage(char *args[]) {
  char *program_name = args[0];
  printf("Usage: %s <command> [options]\n\n", program_name);

  printf("Commands:\n");
  printf("  encrypt <input> [output]    Encrypt the input file\n");
  printf("  decrypt <input> [output]    Decrypt the input file\n\n");

  printf("Options:\n");
  printf("  --help                      Display this help message\n");
  printf("  --version                   Display version information\n\n");

  printf("Arguments:\n");
  printf("  <input>                     Path to the input file\n");
  printf("  [output]                    Path to the output file (optional)\n");
  printf("                              If omitted, output goes to stdout\n\n");

  printf("Examples:\n");
  printf("  %s encrypt secret.txt encrypted.bin\n", program_name);
  printf("  %s decrypt encrypted.bin decrypted.txt\n", program_name);
  printf("  %s encrypt message.txt\n", program_name);
  printf("  %s --help\n\n", program_name);
}

int get_password(char *buf, size_t size, const char *prompt) {
  struct termios old, new;
  printf("%s", prompt);
  fflush(stdout);

  tcgetattr(STDIN_FILENO, &old);
  new = old;
  new.c_lflag &= ~ECHO;

  tcsetattr(STDIN_FILENO, TCSANOW, &new);
  // Read password
  if (fgets(buf, size, stdin) == NULL) {
    tcsetattr(STDIN_FILENO, TCSANOW, &old);
    return -1;
  }

  // Restore echo
  tcsetattr(STDIN_FILENO, TCSANOW, &old);
  printf("\n");

  // Remove newline
  buf[strcspn(buf, "\n")] = '\0';
  return 0;
}

void encrypt_mode(char *args[]) {
  FILE *file = fopen(args[2], "rb");

  if (file == NULL) {
    printf("Could not open the input file.");
    exit(-1);
  }

  char pass[256];
  char repass[256];
  if (get_password(pass, sizeof(pass), "Enter your password: ") != 0) {
    exit(1);
  }

  if (get_password(repass, sizeof(repass), "Confirm your password: ") != 0) {
    memset(pass, 0, sizeof(pass));
    exit(1);
  }

  if (strcmp(pass, repass) != 0) {
    printf("Passwords doesnt match. Try again.\n");
    exit(1);
  }

  unsigned char salt[crypto_pwhash_SALTBYTES];
  unsigned char derived_key[crypto_box_SEEDBYTES];

  generate_salt(salt);
  char hex[crypto_pwhash_SALTBYTES * 2 + 1];
  sodium_bin2hex(hex, sizeof hex, salt, sizeof salt);

  if (crypto_pwhash(derived_key, sizeof derived_key, pass, strlen(pass), salt,
                    crypto_pwhash_OPSLIMIT_INTERACTIVE,
                    crypto_pwhash_MEMLIMIT_INTERACTIVE,
                    crypto_pwhash_ALG_DEFAULT) != 0) {
    exit(1);
  }

  char hex_key[sizeof derived_key * 2 + 1];
  sodium_bin2hex(hex_key, sizeof hex_key, derived_key, sizeof derived_key);

  encrypt_file(file, args[3], salt, derived_key);

  printf("File encrypted: %s\n", args[3]);
  memset(pass, 0, sizeof(pass));
  memset(repass, 0, sizeof(repass));
  memset(derived_key, 0, sizeof(derived_key));
  fclose(file);
}

void encrypt_file(FILE *fp, const char *output, unsigned char *salt, unsigned char *key)
{
  long size = file_size(fp);
  unsigned char nonce[crypto_secretbox_NONCEBYTES];
  unsigned char *buffer = (unsigned char *)malloc(size * sizeof(char));

  if (buffer == NULL) {
    printf("Failed to allocate memory for file content.\n");
    fclose(fp);
    exit(1);
  }

  fread(buffer, 1, size, fp);
  generate_nonce(nonce);

  char nonce_hex[crypto_secretbox_NONCEBYTES * 2 + 1];
  sodium_bin2hex(nonce_hex, sizeof nonce_hex, nonce, sizeof nonce);
  unsigned char *ciphertext = malloc(crypto_secretbox_MACBYTES + size);

  if (crypto_secretbox_easy(ciphertext, buffer, size, nonce, key) != 0) {
    printf("Could not encrypt the text.\n");
    exit(1);
  }

  char cipher_hex[crypto_secretbox_MACBYTES + 1];
  sodium_bin2hex(cipher_hex, sizeof cipher_hex, ciphertext, sizeof ciphertext);

  FILE *outfile = fopen(output, "wb");
  fwrite(salt, 1, crypto_pwhash_SALTBYTES, outfile);
  fwrite(nonce, 1, crypto_secretbox_NONCEBYTES, outfile);
  fwrite(ciphertext, 1, crypto_secretbox_MACBYTES + size, outfile);
  fclose(outfile);
  free(buffer);
  free(ciphertext);
}

void decrypt_mode(char *args[]) {
  FILE *fp = fopen(args[2], "rb");

  if (fp == NULL) {
    printf("Error opening file.\n");
    exit(1);
  }

  char pass[256];

  if (get_password(pass, sizeof(pass), "Enter the password: ") != 0) {
    memset(pass, 0, sizeof(pass));
    exit(1);
  }

  unsigned char salt[crypto_pwhash_SALTBYTES];
  fread(salt, 1, crypto_pwhash_SALTBYTES, fp);

  unsigned char nonce[crypto_secretbox_NONCEBYTES];
  fread(nonce, 1, crypto_secretbox_NONCEBYTES, fp);

  long remaining_size =
      file_size(fp) - crypto_pwhash_SALTBYTES - crypto_secretbox_NONCEBYTES;
  unsigned char *ciphertext = malloc(remaining_size);
  fread(ciphertext, 1, remaining_size, fp);

  unsigned char derived_key[crypto_box_SEEDBYTES];
  if (crypto_pwhash(derived_key, sizeof derived_key, pass, strlen(pass), salt,
                    crypto_pwhash_OPSLIMIT_INTERACTIVE,
                    crypto_pwhash_MEMLIMIT_INTERACTIVE,
                    crypto_pwhash_ALG_DEFAULT) != 0) {
    exit(1);
  }

  unsigned char *decrypted = malloc(remaining_size - crypto_secretbox_MACBYTES);
  if (crypto_secretbox_open_easy(decrypted, ciphertext, remaining_size, nonce,
                                 derived_key) != 0) {
    printf("Decryption failed - wrong password or corrupted file.\n");
    exit(1);
  }

  FILE *outfile = fopen(args[3], "wb");

  fwrite(decrypted, 1, remaining_size - crypto_secretbox_MACBYTES, outfile);

  printf("File decrypted correctly. Output file: %s", args[3]);
  memset(pass, 0, sizeof(pass));
  free(ciphertext);
  free(decrypted);
  fclose(outfile);
  fclose(fp);
}

long file_size(FILE *fp) {
  long size;
  long current_pos;

  current_pos = ftell(fp);
  fseek(fp, 0, SEEK_END);

  size = ftell(fp);
  fseek(fp, current_pos, SEEK_SET);

  return size;
}

void generate_salt(unsigned char salt[crypto_pwhash_SALTBYTES]) {
  randombytes_buf(salt, crypto_pwhash_SALTBYTES);
}

void generate_nonce(unsigned char size[crypto_secretbox_NONCEBYTES]) {
  randombytes_buf(size, crypto_secretbox_NONCEBYTES);
}
