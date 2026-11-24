/*
 * Axyron-Core Linux helper protocol gate.
 *
 * This binary intentionally does NOT launch workloads. It validates a small,
 * bounded request frame and then refuses with EX_UNAVAILABLE until a reviewed
 * namespace/cgroup/seccomp backend is implemented. Never setuid/setgid this file.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HEADER_SIZE 26u
#define MAX_BODY_SIZE 66u
#define MAX_WORKLOAD_ID 64u
#define EXIT_PROTOCOL 64
#define EXIT_UNAVAILABLE 78

static int read_exact(uint8_t *dst, size_t length) {
    size_t offset = 0;
    while (offset < length) {
        size_t got = fread(dst + offset, 1, length - offset, stdin);
        if (got == 0) return 0;
        offset += got;
    }
    return 1;
}

static uint32_t read_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint16_t read_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static int valid_workload_id(const uint8_t *value, size_t length) {
    if (length == 0 || length > MAX_WORKLOAD_ID) return 0;
    if (!((value[0] >= 'a' && value[0] <= 'z') ||
          (value[0] >= '0' && value[0] <= '9'))) return 0;
    for (size_t i = 0; i < length; ++i) {
        uint8_t c = value[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '_' || c == '-')) return 0;
    }
    return 1;
}

int main(void) {
    uint8_t header[HEADER_SIZE];
    uint8_t body[MAX_BODY_SIZE];
    uint8_t trailing;
    uint32_t body_length;
    uint16_t workload_length;

    if (!read_exact(header, sizeof(header))) {
        fputs("protocol: truncated header\n", stderr);
        return EXIT_PROTOCOL;
    }
    if (memcmp(header, "AXIS", 4) != 0 || header[4] != 1 || header[5] != 1) {
        fputs("protocol: bad magic, version, or message type\n", stderr);
        return EXIT_PROTOCOL;
    }

    body_length = read_u32_be(&header[6]);
    if (body_length < 3 || body_length > MAX_BODY_SIZE) {
        fputs("protocol: body length outside allowed bounds\n", stderr);
        return EXIT_PROTOCOL;
    }
    if (!read_exact(body, body_length)) {
        fputs("protocol: truncated body\n", stderr);
        return EXIT_PROTOCOL;
    }
    if (fread(&trailing, 1, 1, stdin) != 0 || ferror(stdin)) {
        fputs("protocol: trailing data or input error\n", stderr);
        return EXIT_PROTOCOL;
    }

    workload_length = read_u16_be(body);
    if ((size_t)workload_length + 2u != (size_t)body_length ||
        !valid_workload_id(&body[2], workload_length)) {
        fputs("protocol: invalid workload identifier or body layout\n", stderr);
        return EXIT_PROTOCOL;
    }

    /*
     * A valid frame is not authorization. The future service-side registry,
     * policy engine, descriptor verification and OS isolation backend are
     * deliberately absent. Refuse every launch until those controls exist.
     */
    fputs("unavailable: native isolation enforcement is not implemented\n", stderr);
    return EXIT_UNAVAILABLE;
}
