#!/bin/bash
set -euo pipefail
cd /tests
gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsanitize=address,undefined -fno-omit-frame-pointer -g -Iinclude harness.c -o /tmp/harness
/tmp/harness
gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsanitize=address,undefined -fno-omit-frame-pointer -g -Iinclude boundaries.c -o /tmp/boundaries
/tmp/boundaries
gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsanitize=address,undefined -fno-omit-frame-pointer -g -Iinclude reset-boundaries.c -o /tmp/reset-boundaries
/tmp/reset-boundaries
gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsanitize=address,undefined -fno-omit-frame-pointer -g -Iinclude clock-timeout.c -o /tmp/clock-timeout
/tmp/clock-timeout
gcc -std=c99 -Wall -Wextra -Wpedantic -Werror -fsanitize=address,undefined -fno-omit-frame-pointer -g -Iinclude independent.c -o /tmp/independent
/tmp/independent
