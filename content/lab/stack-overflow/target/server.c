#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct session {
    char name[32];
    int role;
};

static int handle_line(const char *input, char *out, size_t out_size) {
    struct session state;
    memset(&state, 0, sizeof(state));
#ifdef VARIANT_patched
    strncpy(state.name, input, sizeof(state.name) - 1);
    state.name[sizeof(state.name) - 1] = '\0';
    state.role = 0;
#else
    strcpy(state.name, input);
#endif
    if (state.role == 0x1337) {
        return snprintf(out, out_size, "CRUCIBLE_STACK_MARKER\n");
    }
    return snprintf(out, out_size, "hello %.31s\n", state.name);
}

int main(void) {
    int server = socket(AF_INET, SOCK_STREAM, 0);
    if (server < 0) return 1;
    int enable = 1;
    setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &enable, sizeof(enable));
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    address.sin_port = htons(9090);
    if (bind(server, (struct sockaddr *)&address, sizeof(address)) != 0) return 1;
    if (listen(server, 8) != 0) return 1;
    for (;;) {
        int client = accept(server, 0, 0);
        if (client < 0) continue;
        char input[512];
        memset(input, 0, sizeof(input));
        ssize_t read_bytes = recv(client, input, sizeof(input) - 1, 0);
        if (read_bytes > 0) {
            while (read_bytes > 0 && (input[read_bytes - 1] == '\n' || input[read_bytes - 1] == '\r')) {
                input[--read_bytes] = '\0';
            }
            char output[128];
            int length = handle_line(input, output, sizeof(output));
            if (length > 0) send(client, output, (size_t)length, 0);
        }
        close(client);
    }
}
