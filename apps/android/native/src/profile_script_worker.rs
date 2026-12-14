//! JNI entry used only by the isolated Android script service.

use jni::{
    EnvUnowned,
    objects::{JByteArray, JClass},
    sys::jbyteArray,
};
use peko_client_core::config::{
    PROFILE_LIMIT,
    profile_extensions::{MAX_SCRIPT_BYTES, encode_script_config, evaluate},
};

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_peko_android_ProfileScriptService_nativeEvaluate(
    mut unowned_env: EnvUnowned<'_>,
    _: JClass<'_>,
    source: JByteArray<'_>,
    config: JByteArray<'_>,
) -> jbyteArray {
    unowned_env
        .with_env(|env| {
            if source.len(env)? > MAX_SCRIPT_BYTES || config.len(env)? > PROFILE_LIMIT {
                return Ok(std::ptr::null_mut());
            }
            let source = env.convert_byte_array(&source)?;
            let config = env.convert_byte_array(&config)?;
            let (Ok(source), Ok(config)) = (
                std::str::from_utf8(&source),
                serde_json::from_slice(&config),
            ) else {
                return Ok(std::ptr::null_mut());
            };
            let Ok(candidate) =
                evaluate(source, &config).and_then(|candidate| encode_script_config(&candidate))
            else {
                return Ok(std::ptr::null_mut());
            };
            env.byte_array_from_slice(&candidate)
                .map(JByteArray::into_raw)
        })
        .resolve::<jni::errors::LogErrorAndDefault>()
}
