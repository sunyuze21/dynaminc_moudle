/*
 * dynamic_module C ABI
 *
 * 插件必须导出：
 *   - moudles_id / moudles_author / moudles_version / moudles_license
 *   - moudles_description（可选）
 *   - get_all_hook
 *
 * hook 返回值中的 data 只需在 hook 返回前保持有效，框架会立即复制。
 */
#ifndef DYNAMIC_MODULE_H
#define DYNAMIC_MODULE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    DYNAMIC_MODULE_HOOK_PASS  = 0,
    DYNAMIC_MODULE_HOOK_FAIL  = 1,
    DYNAMIC_MODULE_HOOK_FATAL = 2
} dynamic_module_hook_status_t;

typedef struct {
    int32_t status;
    int32_t code;
    const uint8_t *data;
    size_t data_len;
} dynamic_module_hook_return_t;

typedef dynamic_module_hook_return_t (*dynamic_module_hook_fn)(
    const char *position,
    void *data
);

typedef const char *(*dynamic_module_meta_fn)(void);
typedef const char *const *(*dynamic_module_get_all_hook_fn)(void);

#ifdef __cplusplus
}
#endif

#endif /* DYNAMIC_MODULE_H */
