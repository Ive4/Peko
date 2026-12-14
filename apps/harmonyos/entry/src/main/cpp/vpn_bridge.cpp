#include <napi/native_api.h>

#include <cmath>
#include <cstdint>
#include <cstring>
#include <dlfcn.h>
#include <limits.h>
#include <memory>
#include <new>
#include <unistd.h>
#include <utility>

extern "C" int peko_harmony_vpn_available();
extern "C" int peko_harmony_owner_available();
extern "C" int peko_harmony_rules_read(const char *root, char *output, size_t capacity);
extern "C" int peko_harmony_rules_save(const char *root, const char *draft, char *output, size_t capacity);
extern "C" int peko_harmony_vpn_prepare_owners(const char *generation, const char *token, const char *capability,
    char *output, size_t capacity);
extern "C" int peko_harmony_owner_take(const char *generation, char *output, size_t capacity);
extern "C" int peko_harmony_owner_resolve(const char *generation, const char *answer);
extern "C" int peko_harmony_scope_read(const char *root, char *output, size_t capacity);
extern "C" int peko_harmony_scope_save(const void *control, const char *draft, char *output, size_t capacity);
extern "C" int peko_harmony_scope_resolve(const char *evidence, char *output, size_t capacity);
extern "C" int peko_harmony_vpn_control(const char *root, const void **output);
extern "C" void peko_harmony_vpn_control_retain(const void *control);
extern "C" void peko_harmony_vpn_control_release(const void *control);
extern "C" int peko_harmony_vpn_reserve(const void *control, const char *generation, const char *scope);
extern "C" int peko_harmony_vpn_prepare_stop(const void *control, const char *generation, int failed_only);
extern "C" int peko_harmony_vpn_finish_stop(const void *control, const char *generation);
extern "C" int peko_harmony_vpn_begin(const char *root, const char *generation, char *output, size_t capacity);
extern "C" int peko_harmony_vpn_prepare(const char *generation, const char *token);
extern "C" int peko_harmony_vpn_attach(const char *generation, int owned_fd);
extern "C" int peko_harmony_vpn_cancel(const char *generation);
extern "C" int peko_harmony_vpn_stop(const char *generation);
extern "C" int peko_harmony_vpn_finish(const char *generation, int failed);
extern "C" int peko_harmony_vpn_running(const char *generation);
extern "C" int peko_harmony_vpn_receipt(const char *root, char *output, size_t capacity);

namespace {
using Cancelled = int (*)(const void *);

struct MeowSymbols {
    char *(*run)(const char *, Cancelled, const void *) = nullptr;
    char *(*attach)(int, const char *) = nullptr;
    char *(*attach_h2)(int, const char *, const char *) = nullptr;
    char *(*take_owners_h2)(const char *) = nullptr;
    void (*resolve_owner_h2)(const char *, uint32_t, int, const char *) = nullptr;
    int (*active)() = nullptr;
    void (*stop_tun)() = nullptr;
    void (*stop_core)() = nullptr;
    void (*free_result)(char *) = nullptr;
};

template<typename T>
T symbol(void *library, const char *name) {
    // POSIX permits converting results of dlsym to the declared function pointer type.
    return reinterpret_cast<T>(dlsym(library, name));
}

MeowSymbols open_meow() {
    void *library = dlopen("libflclash_rust.so", RTLD_NOW | RTLD_LOCAL);
    if (library == nullptr) {
        return {};
    }
    MeowSymbols api;
    api.run = symbol<decltype(api.run)>(library, "FlClashRunH1");
    api.attach = symbol<decltype(api.attach)>(library, "FlClashStartTunH1");
    api.active = symbol<decltype(api.active)>(library, "FlClashTunActiveH1");
    api.stop_tun = symbol<decltype(api.stop_tun)>(library, "FlClashStopTun");
    api.stop_core = symbol<decltype(api.stop_core)>(library, "FlClashStopCore");
    api.free_result = symbol<decltype(api.free_result)>(library, "FlClashFree");
    if (!(api.run && api.attach && api.active && api.stop_tun && api.stop_core && api.free_result)) {
        dlclose(library);
        return {};
    }
    api.attach_h2 = symbol<decltype(api.attach_h2)>(library, "FlClashStartTunH2");
    api.take_owners_h2 = symbol<decltype(api.take_owners_h2)>(library, "FlClashTakeOwnersH2");
    api.resolve_owner_h2 = symbol<decltype(api.resolve_owner_h2)>(library, "FlClashResolveOwnerH2");
    // Meow's process-wide runtime retains its worker threads between VPN sessions.
    return api;
}

const MeowSymbols &meow() {
    static const MeowSymbols api = open_meow();
    return api;
}

enum class Action {
    Control, Reserve, PrepareStop, FinishStop, Begin, Prepare, Attach, Stop, Finish, Running, Receipt,
    ScopeRead, ScopeSave, ScopeResolve, RulesRead, RulesSave, PrepareOwners, OwnerTake, OwnerResolve
};

// A receipt can contain two 256-entry scopes; the extra byte terminates the JSON.
constexpr size_t JSON_CAPACITY = 72 * 1024 + 1;
constexpr size_t RULE_JSON_CAPACITY = 1024 * 1024 + 1;

struct ReleaseControl {
    void operator()(const void *control) const {
        peko_harmony_vpn_control_release(control);
    }
};
using NativeControl = std::unique_ptr<const void, ReleaseControl>;
constexpr napi_type_tag CONTROL_TAG {0xe3a3515f0a0b4e91, 0x94d3cefaa170e954};

struct VpnWork {
    Action action;
    char first[PATH_MAX] = {};
    char second[65] = {};
    std::unique_ptr<char[]> payload;
    std::unique_ptr<char[]> output;
    NativeControl control;
    int fd = -1;
    bool failed = false;
    int result = -1;
    size_t capacity = JSON_CAPACITY;
    napi_deferred deferred = nullptr;
    napi_async_work work = nullptr;

    ~VpnWork() {
        if (fd >= 0) {
            close(fd);
        }
    }
};

napi_value fail(napi_env env) {
    napi_throw_error(env, nullptr, "Invalid or unavailable VPN operation");
    return nullptr;
}

bool string_arg(napi_env env, napi_value value, char *out, size_t capacity) {
    size_t length = 0;
    return napi_get_value_string_utf8(env, value, nullptr, 0, &length) == napi_ok &&
        length > 0 && length < capacity &&
        napi_get_value_string_utf8(env, value, out, capacity, nullptr) == napi_ok &&
        std::strlen(out) == length;
}

NativeControl *control_arg(napi_env env, napi_value value) {
    bool tagged = false;
    void *handle = nullptr;
    if (napi_check_object_type_tag(env, value, &CONTROL_TAG, &tagged) != napi_ok ||
        !tagged || napi_unwrap(env, value, &handle) != napi_ok) {
        return nullptr;
    }
    return static_cast<NativeControl *>(handle);
}

void finalize_control(napi_env, void *data, void *) {
    delete static_cast<NativeControl *>(data);
}

napi_status control_result(napi_env env, VpnWork &work, napi_value *value) {
    if (!work.control) {
        return napi_get_null(env, value);
    }
    auto handle = std::unique_ptr<NativeControl>(new (std::nothrow) NativeControl(std::move(work.control)));
    if (!handle) {
        return napi_generic_failure;
    }
    napi_status status = napi_create_object(env, value);
    if (status == napi_ok) {
        status = napi_type_tag_object(env, *value, &CONTROL_TAG);
    }
    if (status == napi_ok) {
        status = napi_wrap(env, *value, handle.get(), finalize_control, nullptr, nullptr);
        if (status == napi_ok) {
            handle.release();
        }
    }
    return status;
}

void execute(napi_env, void *data) {
    auto &work = *static_cast<VpnWork *>(data);
    switch (work.action) {
        case Action::Control: {
            const void *control = nullptr;
            work.result = peko_harmony_vpn_control(work.first, &control);
            work.control.reset(control);
            break;
        }
        case Action::Reserve:
            work.result = peko_harmony_vpn_reserve(work.control.get(), work.second, work.payload.get());
            break;
        case Action::PrepareStop:
            work.result = peko_harmony_vpn_prepare_stop(work.control.get(), work.second, work.failed);
            break;
        case Action::FinishStop:
            work.result = peko_harmony_vpn_finish_stop(work.control.get(), work.second);
            break;
        case Action::Begin:
            work.result = peko_harmony_vpn_begin(work.first, work.second, work.output.get(), JSON_CAPACITY);
            break;
        case Action::Prepare: work.result = peko_harmony_vpn_prepare(work.first, work.second); break;
        case Action::Attach: work.result = peko_harmony_vpn_attach(work.first, std::exchange(work.fd, -1)); break;
        case Action::Stop: work.result = peko_harmony_vpn_stop(work.first); break;
        case Action::Finish: work.result = peko_harmony_vpn_finish(work.first, work.failed); break;
        case Action::Running: work.result = peko_harmony_vpn_running(work.first); break;
        case Action::Receipt:
            work.result = peko_harmony_vpn_receipt(work.first, work.output.get(), JSON_CAPACITY);
            break;
        case Action::ScopeRead:
            work.result = peko_harmony_scope_read(work.first, work.output.get(), JSON_CAPACITY);
            break;
        case Action::ScopeSave:
            work.result = peko_harmony_scope_save(work.control.get(), work.payload.get(),
                work.output.get(), JSON_CAPACITY);
            break;
        case Action::ScopeResolve:
            work.result = peko_harmony_scope_resolve(work.payload.get(), work.output.get(), JSON_CAPACITY);
            break;
        case Action::RulesRead:
            work.result = peko_harmony_rules_read(work.first, work.output.get(), work.capacity);
            break;
        case Action::RulesSave:
            work.result = peko_harmony_rules_save(work.first, work.payload.get(), work.output.get(), work.capacity);
            break;
        case Action::PrepareOwners:
            work.result = peko_harmony_vpn_prepare_owners(work.first, work.second, work.payload.get(),
                work.output.get(), work.capacity);
            break;
        case Action::OwnerTake:
            work.result = peko_harmony_owner_take(work.first, work.output.get(), work.capacity);
            break;
        case Action::OwnerResolve:
            work.result = peko_harmony_owner_resolve(work.first, work.payload.get());
            break;
    }
}

void complete(napi_env env, napi_status status, void *data) {
    std::unique_ptr<VpnWork> work(static_cast<VpnWork *>(data));
    napi_value value = nullptr;
    if (status == napi_ok && work->result >= 0) {
        switch (work->action) {
            case Action::Control:
                status = control_result(env, *work, &value);
                break;
            case Action::PrepareStop:
            case Action::FinishStop:
                status = napi_create_int32(env, work->result, &value);
                break;
            case Action::Begin:
            case Action::Receipt:
            case Action::ScopeRead:
            case Action::ScopeSave:
            case Action::ScopeResolve:
            case Action::RulesRead:
            case Action::RulesSave:
            case Action::PrepareOwners:
            case Action::OwnerTake:
                status = napi_create_string_utf8(env, work->output.get(), NAPI_AUTO_LENGTH, &value);
                break;
            case Action::Prepare:
            case Action::Running:
            case Action::Reserve:
                status = napi_get_boolean(env, work->result != 0, &value);
                break;
            default:
                status = napi_get_undefined(env, &value);
                break;
        }
    }
    if (status == napi_ok && value != nullptr) {
        napi_resolve_deferred(env, work->deferred, value);
    } else {
        napi_value message = nullptr;
        napi_value reason = nullptr;
        if ((napi_create_string_utf8(env, "VPN operation failed", NAPI_AUTO_LENGTH, &message) == napi_ok &&
             message != nullptr && napi_create_error(env, nullptr, message, &reason) == napi_ok && reason != nullptr) ||
            (napi_get_undefined(env, &reason) == napi_ok && reason != nullptr)) {
            napi_reject_deferred(env, work->deferred, reason);
        }
    }
    napi_delete_async_work(env, work->work);
}

template<Action action>
napi_value queue(napi_env env, napi_callback_info info) {
    constexpr bool uses_control = action == Action::Reserve || action == Action::PrepareStop ||
        action == Action::FinishStop || action == Action::ScopeSave;
    constexpr bool second_string = action == Action::Begin || action == Action::Prepare ||
        action == Action::Reserve || action == Action::PrepareStop || action == Action::FinishStop ||
        action == Action::PrepareOwners;
    constexpr bool rules_json = action == Action::RulesRead || action == Action::RulesSave;
    constexpr bool reads_json = action == Action::Begin || action == Action::Receipt ||
        action == Action::ScopeRead || action == Action::ScopeSave || action == Action::ScopeResolve ||
        rules_json || action == Action::PrepareOwners || action == Action::OwnerTake;
    constexpr bool sends_json = action == Action::Reserve || action == Action::ScopeSave ||
        action == Action::ScopeResolve || action == Action::RulesSave || action == Action::PrepareOwners ||
        action == Action::OwnerResolve;
    constexpr size_t expected = action == Action::PrepareStop || action == Action::Reserve ||
        action == Action::PrepareOwners ? 3 :
        (second_string || action == Action::Attach || action == Action::Finish || action == Action::ScopeSave ||
         action == Action::RulesSave || action == Action::OwnerResolve ? 2 : 1);
    size_t count = 4;
    napi_value args[4];
    if (napi_get_cb_info(env, info, &count, args, nullptr, nullptr) != napi_ok || count < expected) {
        return fail(env);
    }

    int owned_fd = -1;
    if constexpr (action == Action::Attach) {
        double fd;
        if (napi_get_value_double(env, args[1], &fd) != napi_ok || !std::isfinite(fd) ||
            fd < 0 || fd > INT32_MAX || std::floor(fd) != fd) {
            return fail(env);
        }
        owned_fd = static_cast<int>(fd);
    }
    auto work = std::unique_ptr<VpnWork>(new (std::nothrow) VpnWork {action});
    if (!work) {
        if (owned_fd >= 0) {
            close(owned_fd);
        }
        return fail(env);
    }
    work->fd = owned_fd;
    work->capacity = rules_json || action == Action::PrepareOwners ? RULE_JSON_CAPACITY : JSON_CAPACITY;
    if (count != expected) {
        return fail(env);
    }
    if constexpr (uses_control) {
        auto *handle = control_arg(env, args[0]);
        if (handle == nullptr || !*handle) {
            return fail(env);
        }
        peko_harmony_vpn_control_retain(handle->get());
        work->control.reset(handle->get());
    } else if constexpr (action != Action::ScopeResolve) {
        if (!string_arg(env, args[0], work->first, sizeof(work->first))) {
            return fail(env);
        }
    }
    if constexpr (second_string) {
        if (!string_arg(env, args[1], work->second, sizeof(work->second))) {
            return fail(env);
        }
    }
    if constexpr (action == Action::Finish || action == Action::PrepareStop) {
        if (napi_get_value_bool(env, args[expected - 1], &work->failed) != napi_ok) {
            return fail(env);
        }
    }
    if constexpr (sends_json) {
        work->payload.reset(new (std::nothrow) char[work->capacity]);
        if (!work->payload || !string_arg(env, args[expected - 1], work->payload.get(), work->capacity)) {
            return fail(env);
        }
    }
    if constexpr (reads_json) {
        work->output.reset(new (std::nothrow) char[work->capacity]);
        if (!work->output) {
            return fail(env);
        }
    }
    napi_value promise;
    napi_value name;
    if (napi_create_promise(env, &work->deferred, &promise) != napi_ok ||
        napi_create_string_utf8(env, "ClashVpnSession", NAPI_AUTO_LENGTH, &name) != napi_ok ||
        napi_create_async_work(env, nullptr, name, execute, complete, work.get(), &work->work) != napi_ok) {
        return fail(env);
    }
    if (napi_queue_async_work(env, work->work) != napi_ok) {
        napi_delete_async_work(env, work->work);
        return fail(env);
    }
    work.release();
    return promise;
}

napi_value release_control(napi_env env, napi_callback_info info) {
    size_t count = 1;
    napi_value arg;
    napi_value value;
    if (napi_get_cb_info(env, info, &count, &arg, nullptr, nullptr) != napi_ok || count != 1 ||
        napi_get_undefined(env, &value) != napi_ok) {
        return fail(env);
    }
    auto *handle = control_arg(env, arg);
    if (handle == nullptr) {
        return fail(env);
    }
    handle->reset();
    return value;
}

napi_value available(napi_env env, napi_callback_info) {
    napi_value value;
    if (napi_get_boolean(env, peko_harmony_vpn_available() != 0, &value) != napi_ok) {
        return fail(env);
    }
    return value;
}

napi_value owners_available(napi_env env, napi_callback_info) {
    napi_value value;
    if (napi_get_boolean(env, peko_harmony_owner_available() != 0, &value) != napi_ok) {
        return fail(env);
    }
    return value;
}

napi_value cancel(napi_env env, napi_callback_info info) {
    size_t count = 2;
    napi_value args[2];
    char generation[33];
    napi_value value;
    if (napi_get_cb_info(env, info, &count, args, nullptr, nullptr) != napi_ok || count != 1 ||
        !string_arg(env, args[0], generation, sizeof(generation)) ||
        napi_get_boolean(env, peko_harmony_vpn_cancel(generation) == 0, &value) != napi_ok) {
        return fail(env);
    }
    return value;
}
} // namespace

extern "C" int peko_harmony_meow_available() { return meow().run != nullptr; }
extern "C" char *peko_harmony_meow_run(const char *settings, Cancelled cancelled, const void *context) {
    return meow().run(settings, cancelled, context);
}
extern "C" char *peko_harmony_meow_attach(int fd, const char *settings) { return meow().attach(fd, settings); }
extern "C" int peko_harmony_meow_h2_available() {
    return meow().attach_h2 && meow().take_owners_h2 && meow().resolve_owner_h2;
}
extern "C" char *peko_harmony_meow_attach_h2(int fd, const char *settings, const char *generation) {
    return meow().attach_h2(fd, settings, generation);
}
extern "C" char *peko_harmony_meow_take_owners_h2(const char *generation) {
    return meow().take_owners_h2(generation);
}
extern "C" void peko_harmony_meow_resolve_owner_h2(const char *generation, uint32_t id, int uid, const char *bundle) {
    meow().resolve_owner_h2(generation, id, uid, bundle);
}
extern "C" int peko_harmony_meow_tun_active() { return meow().active(); }
extern "C" void peko_harmony_meow_stop_tun() { meow().stop_tun(); }
extern "C" void peko_harmony_meow_stop_core() { meow().stop_core(); }
extern "C" void peko_harmony_meow_free(char *value) { meow().free_result(value); }

void define_vpn_exports(napi_env env, napi_value exports) {
    const napi_property_descriptor properties[] = {
        {"vpnAvailable", nullptr, available, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnControl", nullptr, queue<Action::Control>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnReleaseControl", nullptr, release_control, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnReserve", nullptr, queue<Action::Reserve>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnPrepareStop", nullptr, queue<Action::PrepareStop>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnFinishStop", nullptr, queue<Action::FinishStop>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnBegin", nullptr, queue<Action::Begin>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnPrepare", nullptr, queue<Action::Prepare>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnAttach", nullptr, queue<Action::Attach>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnCancel", nullptr, cancel, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnStop", nullptr, queue<Action::Stop>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnFinish", nullptr, queue<Action::Finish>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnRunning", nullptr, queue<Action::Running>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnReceipt", nullptr, queue<Action::Receipt>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"scopeRead", nullptr, queue<Action::ScopeRead>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"scopeSave", nullptr, queue<Action::ScopeSave>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"scopeResolve", nullptr, queue<Action::ScopeResolve>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"applicationRules", nullptr, queue<Action::RulesRead>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"saveApplicationRules", nullptr, queue<Action::RulesSave>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnPrepareOwners", nullptr, queue<Action::PrepareOwners>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"ownerAvailable", nullptr, owners_available, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"takeOwners", nullptr, queue<Action::OwnerTake>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"resolveOwner", nullptr, queue<Action::OwnerResolve>, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    napi_define_properties(env, exports, sizeof(properties) / sizeof(properties[0]), properties);
}
