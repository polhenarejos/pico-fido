/*
 * This file is part of the Pico FIDO distribution (https://github.com/polhenarejos/pico-fido).
 * Copyright (c) 2026 Pol Henarejos.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, version 3.
 */

#include "../../pico-keys-sdk/config/mldsa/mldsa_native_config.h"
#include <stdlib.h>

#define MLD_CONFIG_REDUCE_RAM
#define MLD_CONFIG_CUSTOM_ALLOC_FREE
#define MLD_CUSTOM_ALLOC(v, T, N) T *v = (T *)calloc((N), sizeof(T))
#define MLD_CUSTOM_FREE(v, T, N) free(v)
