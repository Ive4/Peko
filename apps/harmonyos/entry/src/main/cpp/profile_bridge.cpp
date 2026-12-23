#include <napi/native_api.h>

#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <limits.h>
#include <memory>
#include <new>
#include <string>
#include <unistd.h>
#include <utility>

extern "C" int peko_harmony_import_profile(const char *root, int owned_fd);
extern "C" int peko_harmony_saved_profile(const char *root);
extern "C" char *peko_harmony_plugin_action(const char *root, const char *request_json);
extern "C" char *peko_harmony_app_action(const char *root, const char *request_json);
extern "C" void peko_harmony_string_free(char *ptr);
void define_vpn_exports(napi_env env, napi_value exports);

namespace {
struct ProfileWork {
    char root[PATH_MAX];
    int fd = -1;
    int result = -1;
    napi_deferred deferred = nullptr;
    napi_async_work work = nullptr;

    ~ProfileWork() {
        if (fd >= 0) {
            close(fd);
        }
    }
};

napi_value fail(napi_env env, const char *message) {
    napi_throw_error(env, nullptr, message);
    return nullptr;
}

void execute(napi_env, void *data) {
    auto &work = *static_cast<ProfileWork *>(data);
    if (work.fd >= 0) {
        work.result = peko_harmony_import_profile(work.root, std::exchange(work.fd, -1));
    } else {
        work.result = peko_harmony_saved_profile(work.root);
    }
}

void complete(napi_env env, napi_status status, void *data) {
    std::unique_ptr<ProfileWork> work(static_cast<ProfileWork *>(data));
    napi_value result = nullptr;
    if (status == napi_ok && work->result >= 0 &&
        napi_get_boolean(env, work->result == 1, &result) == napi_ok && result != nullptr) {
        napi_resolve_deferred(env, work->deferred, result);
    } else {
        constexpr char message[] = "Unable to process the local profile";
        napi_value reason = nullptr;
        napi_value error = nullptr;
        if ((napi_create_string_utf8(env, message, NAPI_AUTO_LENGTH, &reason) == napi_ok && reason != nullptr &&
             napi_create_error(env, nullptr, reason, &error) == napi_ok && error != nullptr) ||
            (napi_get_undefined(env, &error) == napi_ok && error != nullptr)) {
            napi_reject_deferred(env, work->deferred, error);
        }
    }
    napi_delete_async_work(env, work->work);
}

napi_value queue(napi_env env, napi_callback_info info, bool importing) {
    size_t count = 2;
    napi_value args[2];
    if (napi_get_cb_info(env, info, &count, args, nullptr, nullptr) != napi_ok || count != (importing ? 2 : 1)) {
        return fail(env, "Invalid local profile request");
    }

    auto work = std::unique_ptr<ProfileWork>(new (std::nothrow) ProfileWork {});
    if (!work) {
        return fail(env, "Unable to allocate local profile work");
    }
    size_t length;
    if (napi_get_value_string_utf8(env, args[0], nullptr, 0, &length) != napi_ok ||
        length == 0 || length >= sizeof(work->root) ||
        napi_get_value_string_utf8(env, args[0], work->root, sizeof(work->root), nullptr) != napi_ok ||
        std::strlen(work->root) != length) {
        return fail(env, "Invalid application files directory");
    }

    if (importing) {
        int32_t source_fd;
        if (napi_get_value_int32(env, args[1], &source_fd) != napi_ok || source_fd < 0) {
            return fail(env, "Invalid selected file descriptor");
        }
        work->fd = fcntl(source_fd, F_DUPFD_CLOEXEC, 0);
        if (work->fd < 0) {
            return fail(env, "Unable to read the selected file");
        }
    }

    napi_value promise;
    napi_value name;
    if (napi_create_promise(env, &work->deferred, &promise) != napi_ok ||
        napi_create_string_utf8(env, "PekoLocalProfile", NAPI_AUTO_LENGTH, &name) != napi_ok ||
        napi_create_async_work(env, nullptr, name, execute, complete, work.get(), &work->work) != napi_ok) {
        return fail(env, "Unable to prepare local profile work");
    }
    if (napi_queue_async_work(env, work->work) != napi_ok) {
        napi_delete_async_work(env, work->work);
        return fail(env, "Unable to schedule local profile work");
    }
    work.release();
    return promise;
}

napi_value import_profile(napi_env env, napi_callback_info info) {
    return queue(env, info, true);
}

napi_value saved_profile(napi_env env, napi_callback_info info) {
    return queue(env, info, false);
}

struct JsonActionWork {
    std::string root;
    std::string request;
    char *(*handler)(const char *, const char *) = nullptr;
    const char *error_message = "Unable to run action";
    char *response = nullptr;
    napi_deferred deferred = nullptr;
    napi_async_work work = nullptr;

    ~JsonActionWork() {
        if (response != nullptr) {
            peko_harmony_string_free(response);
            response = nullptr;
        }
    }
};

void execute_json_action(napi_env, void *data) {
    auto &work = *static_cast<JsonActionWork *>(data);
    work.response = work.handler(work.root.c_str(), work.request.c_str());
}

void complete_json_action(napi_env env, napi_status status, void *data) {
    std::unique_ptr<JsonActionWork> work(static_cast<JsonActionWork *>(data));
    napi_value result = nullptr;
    if (status == napi_ok && work->response != nullptr &&
        napi_create_string_utf8(env, work->response, NAPI_AUTO_LENGTH, &result) == napi_ok &&
        result != nullptr) {
        napi_resolve_deferred(env, work->deferred, result);
    } else {
        napi_value reason = nullptr;
        napi_value error = nullptr;
        if ((napi_create_string_utf8(env, work->error_message, NAPI_AUTO_LENGTH, &reason) == napi_ok &&
             reason != nullptr && napi_create_error(env, nullptr, reason, &error) == napi_ok && error != nullptr) ||
            (napi_get_undefined(env, &error) == napi_ok && error != nullptr)) {
            napi_reject_deferred(env, work->deferred, error);
        }
    }
    napi_delete_async_work(env, work->work);
}

bool read_utf8_arg(napi_env env, napi_value value, std::string *out, size_t max_len) {
    size_t length = 0;
    if (napi_get_value_string_utf8(env, value, nullptr, 0, &length) != napi_ok || length > max_len) {
        return false;
    }
    std::string buffer(length, '\0');
    size_t copied = 0;
    if (napi_get_value_string_utf8(env, value, buffer.data(), length + 1, &copied) != napi_ok ||
        copied != length || std::strlen(buffer.c_str()) != length) {
        return false;
    }
    *out = std::move(buffer);
    return true;
}

napi_value queue_json_action(
    napi_env env,
    napi_callback_info info,
    char *(*handler)(const char *, const char *),
    size_t max_request_len,
    const char *work_name,
    const char *error_message
) {
    size_t count = 2;
    napi_value args[2];
    if (napi_get_cb_info(env, info, &count, args, nullptr, nullptr) != napi_ok || count != 2) {
        return fail(env, "Invalid action arguments");
    }
    auto work = std::unique_ptr<JsonActionWork>(new (std::nothrow) JsonActionWork{});
    if (!work) {
        return fail(env, "Unable to allocate action work");
    }
    work->handler = handler;
    work->error_message = error_message;
    if (!read_utf8_arg(env, args[0], &work->root, PATH_MAX - 1) || work->root.empty()) {
        return fail(env, "Invalid application files directory");
    }
    if (!read_utf8_arg(env, args[1], &work->request, max_request_len) || work->request.empty()) {
        return fail(env, "Invalid action payload");
    }
    napi_value promise;
    napi_value name;
    if (napi_create_promise(env, &work->deferred, &promise) != napi_ok ||
        napi_create_string_utf8(env, work_name, NAPI_AUTO_LENGTH, &name) != napi_ok ||
        napi_create_async_work(env, nullptr, name, execute_json_action, complete_json_action,
            work.get(), &work->work) != napi_ok) {
        return fail(env, "Unable to prepare action work");
    }
    if (napi_queue_async_work(env, work->work) != napi_ok) {
        napi_delete_async_work(env, work->work);
        return fail(env, "Unable to schedule action work");
    }
    work.release();
    return promise;
}

napi_value plugin_action(napi_env env, napi_callback_info info) {
    return queue_json_action(
        env,
        info,
        peko_harmony_plugin_action,
        256 * 1024,
        "PekoPluginAction",
        "Unable to run plugin action"
    );
}

napi_value app_action(napi_env env, napi_callback_info info) {
    return queue_json_action(
        env,
        info,
        peko_harmony_app_action,
        12 * 1024 * 1024,
        "PekoAppAction",
        "Unable to run app action"
    );
}

napi_value init(napi_env env, napi_value exports) {
    const napi_property_descriptor properties[] = {
        {"importProfile", nullptr, import_profile, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"savedProfile", nullptr, saved_profile, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"pluginAction", nullptr, plugin_action, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"appAction", nullptr, app_action, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    napi_define_properties(env, exports, sizeof(properties) / sizeof(properties[0]), properties);
    define_vpn_exports(env, exports);
    return exports;
}

napi_module module {1, 0, nullptr, init, "peko_harmony", nullptr, {0}};
} // namespace

extern "C" __attribute__((constructor)) void register_peko_harmony() {
    napi_module_register(&module);
}
