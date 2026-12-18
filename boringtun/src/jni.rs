// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

// temporary, we need to do some verification around these bindings later
#![allow(clippy::missing_safety_doc)]

/// JNI bindings for BoringTun library
use std::ffi::CString;
use std::os::raw::c_char;
use std::ptr;

use jni::objects::{JByteBuffer, JClass, JPrimitiveArray, JString};
use jni::sys::{jbyte, jbyteArray, jint, jlong, jshort, jstring};
use jni::{Env, EnvUnowned, Outcome};

use crate::ffi::new_tunnel;
use crate::ffi::wireguard_read;
use crate::ffi::wireguard_tick;
use crate::ffi::wireguard_write;
use crate::ffi::x25519_key;
use crate::ffi::x25519_key_to_base64;
use crate::ffi::x25519_key_to_hex;
use crate::ffi::x25519_public_key;
use crate::ffi::x25519_secret_key;

use crate::noise::Tunn;
use parking_lot::Mutex;

pub extern "C" fn log_print(_log_string: *const c_char) {
    /*
    XXX:
    Define callback function in app.
    */
}

/// Reads a 32-byte x25519 key out of a Java byte array.
fn read_x25519_key(env: &Env, array: jbyteArray) -> jni::errors::Result<x25519_key> {
    // Safety: `array` is a raw local reference passed in by the JVM as a
    // method argument.
    let array = unsafe { JPrimitiveArray::<jbyte>::from_raw(env, array) };
    let mut key = [0i8; 32];
    array.get_region(env, 0, &mut key)?;
    Ok(x25519_key {
        key: key.map(|b| b as u8),
    })
}

/// Reads the full contents of a Java byte array.
fn read_byte_array(env: &Env, array: jbyteArray) -> jni::errors::Result<Vec<u8>> {
    // Safety: `array` is a raw local reference passed in by the JVM as a
    // method argument.
    let array = unsafe { JPrimitiveArray::<jbyte>::from_raw(env, array) };
    env.convert_byte_array(&array)
}

/// Takes ownership of a C-string returned by an ffi helper and turns it into
/// a Java string, freeing the original allocation.
fn c_string_to_java(env: &mut Env, ptr: *const c_char) -> jni::errors::Result<jstring> {
    let owned = unsafe { CString::from_raw(ptr as *mut c_char) };
    let s = owned.to_string_lossy().into_owned();
    env.new_string(&s).map(|s| s.into_raw())
}

/// Generates new x25519 secret key and converts into java byte array.
#[no_mangle]
#[export_name = "Java_com_cloudflare_app_boringtun_BoringTunJNI_x25519_1secret_1key"]
pub extern "system" fn generate_secret_key<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> jbyteArray {
    match env
        .with_env(|env| -> jni::errors::Result<jbyteArray> {
            Ok(env.byte_array_from_slice(&x25519_secret_key().key)?.into_raw())
        })
        .into_outcome()
    {
        Outcome::Ok(array) => array,
        Outcome::Err(_) | Outcome::Panic(_) => ptr::null_mut(),
    }
}

/// Computes public x25519 key from secret key and converts into java byte array.
#[no_mangle]
#[export_name = "Java_com_cloudflare_app_boringtun_BoringTunJNI_x25519_1public_1key"]
pub extern "system" fn generate_public_key1<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    arg_secret_key: jbyteArray,
) -> jbyteArray {
    match env
        .with_env(|env| -> jni::errors::Result<jbyteArray> {
            let secret_key = read_x25519_key(env, arg_secret_key)?;
            Ok(env.byte_array_from_slice(&x25519_public_key(secret_key).key)?.into_raw())
        })
        .into_outcome()
    {
        Outcome::Ok(array) => array,
        Outcome::Err(_) | Outcome::Panic(_) => ptr::null_mut(),
    }
}

/// Converts x25519 key to hex string.
#[no_mangle]
#[export_name = "Java_com_cloudflare_app_boringtun_BoringTunJNI_x25519_1key_1to_1hex"]
pub extern "system" fn convert_x25519_key_to_hex<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    arg_key: jbyteArray,
) -> jstring {
    match env
        .with_env(|env| -> jni::errors::Result<jstring> {
            let key = read_x25519_key(env, arg_key)?;
            c_string_to_java(env, x25519_key_to_hex(key))
        })
        .into_outcome()
    {
        Outcome::Ok(s) => s,
        Outcome::Err(_) | Outcome::Panic(_) => ptr::null_mut(),
    }
}

/// Converts x25519 key to base64 string.
#[no_mangle]
#[export_name = "Java_com_cloudflare_app_boringtun_BoringTunJNI_x25519_1key_1to_1base64"]
pub extern "system" fn convert_x25519_key_to_base64<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    arg_key: jbyteArray,
) -> jstring {
    match env
        .with_env(|env| -> jni::errors::Result<jstring> {
            let key = read_x25519_key(env, arg_key)?;
            c_string_to_java(env, x25519_key_to_base64(key))
        })
        .into_outcome()
    {
        Outcome::Ok(s) => s,
        Outcome::Err(_) | Outcome::Panic(_) => ptr::null_mut(),
    }
}

/// Creates new tunnel
#[no_mangle]
#[export_name = "Java_com_cloudflare_app_boringtun_BoringTunJNI_new_1tunnel"]
pub extern "system" fn create_new_tunnel<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    arg_secret_key: JString<'local>,
    arg_public_key: JString<'local>,
    arg_preshared_key: JString<'local>,
    keep_alive: jshort,
    index: jint,
) -> jlong {
    match env
        .with_env(|env| -> jni::errors::Result<jlong> {
            let secret_key = CString::new(arg_secret_key.mutf8_chars(env)?.to_string())
                .map_err(|_| jni::errors::Error::ParseFailed("NUL in key".to_string()))?;
            let public_key = CString::new(arg_public_key.mutf8_chars(env)?.to_string())
                .map_err(|_| jni::errors::Error::ParseFailed("NUL in key".to_string()))?;
            let preshared_key = if arg_preshared_key.is_null() {
                None
            } else {
                Some(
                    CString::new(arg_preshared_key.mutf8_chars(env)?.to_string())
                        .map_err(|_| jni::errors::Error::ParseFailed("NUL in key".to_string()))?,
                )
            };

            let tunnel = unsafe {
                new_tunnel(
                    secret_key.as_ptr(),
                    public_key.as_ptr(),
                    preshared_key.as_ref().map_or(ptr::null(), |k| k.as_ptr()),
                    keep_alive as u16,
                    index as u32,
                )
            };

            if tunnel.is_null() {
                Ok(0)
            } else {
                Ok(tunnel as jlong)
            }
        })
        .into_outcome()
    {
        Outcome::Ok(handle) => handle,
        Outcome::Err(_) | Outcome::Panic(_) => 0,
    }
}

/// Encrypts raw IP packets into WG formatted packets.
#[no_mangle]
#[export_name = "Java_com_cloudflare_app_boringtun_BoringTunJNI_wireguard_1write"]
pub extern "system" fn encrypt_raw_packet<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    tunnel: jlong,
    src: jbyteArray,
    src_size: jint,
    dst: JByteBuffer<'local>,
    dst_size: jint,
    op: JByteBuffer<'local>,
) -> jint {
    match env
        .with_env(|env| -> jni::errors::Result<jint> {
            let dst_ptr = env.get_direct_buffer_address(&dst)?;
            let op_ptr = env.get_direct_buffer_address(&op)?;
            let src_bytes = read_byte_array(env, src)?;
            let output = unsafe {
                wireguard_write(
                    tunnel as *const Mutex<Tunn>,
                    src_bytes.as_ptr(),
                    src_size as u32,
                    dst_ptr,
                    dst_size as u32,
                )
            };
            unsafe { *op_ptr = output.op as u8 };
            Ok(output.size as i32)
        })
        .into_outcome()
    {
        Outcome::Ok(size) => size,
        Outcome::Err(_) | Outcome::Panic(_) => 0,
    }
}

/// Decrypts WG formatted packets into raw IP packets.
#[no_mangle]
#[export_name = "Java_com_cloudflare_app_boringtun_BoringTunJNI_wireguard_1read"]
pub extern "system" fn decrypt_to_raw_packet<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    tunnel: jlong,
    src: jbyteArray,
    src_size: jint,
    dst: JByteBuffer<'local>,
    dst_size: jint,
    op: JByteBuffer<'local>,
) -> jint {
    match env
        .with_env(|env| -> jni::errors::Result<jint> {
            let dst_ptr = env.get_direct_buffer_address(&dst)?;
            let op_ptr = env.get_direct_buffer_address(&op)?;
            let src_bytes = read_byte_array(env, src)?;
            let output = unsafe {
                wireguard_read(
                    tunnel as *const Mutex<Tunn>,
                    src_bytes.as_ptr(),
                    src_size as u32,
                    dst_ptr,
                    dst_size as u32,
                )
            };
            unsafe { *op_ptr = output.op as u8 };
            Ok(output.size as i32)
        })
        .into_outcome()
    {
        Outcome::Ok(size) => size,
        Outcome::Err(_) | Outcome::Panic(_) => 0,
    }
}

/// Periodic function that writes WG formatted packets into destination buffer
#[no_mangle]
#[export_name = "Java_com_cloudflare_app_boringtun_BoringTunJNI_wireguard_1tick"]
pub extern "system" fn run_periodic_task<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    tunnel: jlong,
    dst: JByteBuffer<'local>,
    dst_size: jint,
    op: JByteBuffer<'local>,
) -> jint {
    match env
        .with_env(|env| -> jni::errors::Result<jint> {
            let dst_ptr = env.get_direct_buffer_address(&dst)?;
            let op_ptr = env.get_direct_buffer_address(&op)?;
            let output = unsafe {
                wireguard_tick(tunnel as *const Mutex<Tunn>, dst_ptr, dst_size as u32)
            };
            unsafe { *op_ptr = output.op as u8 };
            Ok(output.size as i32)
        })
        .into_outcome()
    {
        Outcome::Ok(size) => size,
        Outcome::Err(_) | Outcome::Panic(_) => 0,
    }
}
