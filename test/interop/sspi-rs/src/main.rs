// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

//! What gsspeer.c does, with sspi-rs.

use std::error::Error;
use std::io::{ErrorKind, Read, Write, stdin, stdout};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sspi::kerberos::{AuthenticatorsCache, ServerProperties};
use sspi::network_client::NetworkClient;
use sspi::{
    AuthIdentity, BufferType, ClientRequestFlags, Credentials, CredentialsBuffers, DataRepresentation, EncryptionFlags,
    Kerberos, KerberosConfig, KerberosServerConfig, Negotiate, NegotiateConfig, NetworkRequest, SecurityBuffer,
    SecurityBufferRef, SecurityStatus, ServerRequestFlags, Sspi, SspiImpl, Username,
};

const REALM: &str = "INTEROP.TEST";
const HOST: &str = "web.interop.test";

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Sends the requests over TCP. That of sspi-rs also has HTTP, which needs a library for TLS.
struct Tcp;

impl NetworkClient for Tcp {
    fn send(&self, request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        let mut stream =
            TcpStream::connect((request.url.host_str().unwrap_or_default(), request.url.port().unwrap_or(88)))?;
        stream.write_all(&request.data)?;

        let mut reply = vec![0; 4];
        stream.read_exact(&mut reply)?;
        reply.resize(4 + u32::from_be_bytes([reply[0], reply[1], reply[2], reply[3]]) as usize, 0);
        stream.read_exact(&mut reply[4..])?;

        Ok(reply)
    }
}

fn get() -> Result<Option<Vec<u8>>> {
    let mut head = [0; 4];
    if let Err(err) = stdin().read_exact(&mut head) {
        return if err.kind() == ErrorKind::UnexpectedEof { Ok(None) } else { Err(err.into()) };
    }

    let mut token = vec![0; u32::from_be_bytes(head) as usize];
    stdin().read_exact(&mut token)?;

    Ok(Some(token))
}

fn need() -> Result<Vec<u8>> {
    get()?.ok_or_else(|| "the input has ended".into())
}

fn put(token: &[u8]) -> Result<()> {
    let mut out = stdout();
    out.write_all(&u32::try_from(token.len())?.to_be_bytes())?;
    out.write_all(token)?;

    Ok(out.flush()?)
}

/// SEC_CHANNEL_BINDINGS, which only has the application data.
fn bindings(data: &str) -> Vec<u8> {
    let mut buffer = vec![0; 24];
    buffer.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buffer.extend_from_slice(&32u32.to_le_bytes());
    buffer.extend_from_slice(data.as_bytes());

    buffer
}

fn buffers(token: Vec<u8>, binding: Option<&str>) -> Vec<SecurityBuffer> {
    let mut input = vec![SecurityBuffer::new(token, BufferType::Token)];
    if let Some(data) = binding {
        input.push(SecurityBuffer::new(bindings(data), BufferType::ChannelBindings));
    }

    input
}

fn wrap(context: &mut impl Sspi, message: &[u8]) -> Result<Vec<u8>> {
    let mut token = vec![0; context.query_context_sizes()?.security_trailer as usize];
    let mut data = message.to_vec();
    context.encrypt_message(
        EncryptionFlags::empty(),
        &mut [SecurityBufferRef::token_buf(&mut token), SecurityBufferRef::data_buf(&mut data)],
    )?;
    token.extend_from_slice(&data);

    Ok(token)
}

fn unwrap(context: &mut impl Sspi, mut token: Vec<u8>) -> Result<Vec<u8>> {
    let mut message = [SecurityBufferRef::stream_buf(&mut token), SecurityBufferRef::data_buf(&mut [])];
    context.decrypt_message(&mut message)?;

    Ok(message[1].data().to_vec())
}

fn initiate<T>(
    context: &mut T,
    target: &str,
    binding: Option<&str>,
    echo: bool,
    flags: ClientRequestFlags,
) -> Result<()>
where
    T: SspiImpl<CredentialsHandle = Option<CredentialsBuffers>> + Sspi,
{
    let identity =
        AuthIdentity { username: Username::new("user", Some(REALM))?, password: String::from("Passw0rd-user").into() };
    let mut credentials = Some(CredentialsBuffers::try_from(Credentials::from(identity))?);
    let mut token = Vec::new();

    loop {
        let mut input = buffers(token, binding);
        let mut output = vec![SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let mut builder = context
            .initialize_security_context()
            .with_credentials_handle(&mut credentials)
            .with_context_requirements(flags)
            .with_target_data_representation(DataRepresentation::Native)
            .with_target_name(target)
            .with_input(&mut input)
            .with_output(&mut output);
        let status = context.initialize_security_context_impl(&mut builder)?.resolve_with_client(&Tcp)?.status;

        if !output[0].buffer.is_empty() {
            put(&output[0].buffer)?;
        }

        if status == SecurityStatus::Ok {
            break;
        }

        token = need()?;
    }

    if echo {
        return answer(context);
    }

    let hello = wrap(context, b"hello")?;
    put(&hello)?;
    eprintln!("{}", String::from_utf8(unwrap(context, need()?)?)?);

    Ok(())
}

fn accept<T>(context: &mut T, name: impl Fn(&T) -> Option<String>, binding: Option<&str>, echo: bool) -> Result<()>
where
    T: SspiImpl<CredentialsHandle = Option<CredentialsBuffers>> + Sspi,
{
    let mut credentials = None;

    loop {
        let mut input = buffers(need()?, binding);
        let mut output = vec![SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let builder = context
            .accept_security_context()
            .with_credentials_handle(&mut credentials)
            .with_context_requirements(ServerRequestFlags::MUTUAL_AUTH | ServerRequestFlags::CONFIDENTIALITY)
            .with_target_data_representation(DataRepresentation::Native)
            .with_input(&mut input)
            .with_output(&mut output);
        let status = context.accept_security_context_impl(builder)?.resolve_with_client(&Tcp)?.status;

        if !output[0].buffer.is_empty() {
            put(&output[0].buffer)?;
        }

        if status == SecurityStatus::Ok {
            break;
        }
    }

    if echo {
        return answer(context);
    }

    let message = String::from_utf8(unwrap(context, need()?)?)?;
    let reply = format!("{}||{message}", name(context).ok_or("the client has no name")?);
    let reply = wrap(context, reply.as_bytes())?;

    put(&reply)
}

fn answer(context: &mut impl Sspi) -> Result<()> {
    while let Some(token) = get()? {
        let message = unwrap(context, token)?;
        let reply = wrap(context, &message)?;
        put(&reply)?;
    }

    Ok(())
}

fn key() -> Result<Vec<u8>> {
    let hex = std::env::var("SERVICE_KEY")?;

    (0..hex.len()).step_by(2).map(|i| Ok(u8::from_str_radix(&hex[i..i + 2], 16)?)).collect()
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let binding = args.iter().find_map(|arg| arg.strip_prefix("bind="));
    let echo = args.iter().any(|arg| arg == "echo");
    let config = KerberosConfig::new_with_kdc_url(&std::env::var("KDC")?, HOST.to_owned());
    let packages = Some("kerberos,!ntlm,!pku2u".to_owned());

    if args[0] == "init" {
        let flags = ClientRequestFlags::MUTUAL_AUTH
            | ClientRequestFlags::INTEGRITY
            | ClientRequestFlags::CONFIDENTIALITY
            | ClientRequestFlags::REPLAY_DETECT
            | ClientRequestFlags::SEQUENCE_DETECT;
        let target = args[2].replace('@', "/");

        if args[1] == "krb5" {
            return initiate(&mut Kerberos::new_client_from_config(config)?, &target, binding, echo, flags);
        }

        let config = NegotiateConfig::new(Box::new(config), packages, HOST.to_owned());

        return initiate(&mut Negotiate::new_client(config)?, &target, binding, echo, flags);
    }

    let config = KerberosServerConfig {
        kerberos_config: config,
        server_properties: ServerProperties::new(
            &["HTTP", HOST],
            None,
            Duration::from_secs(300),
            Some(key()?.into()),
            Arc::new(Mutex::new(AuthenticatorsCache::default())),
        )?,
    };
    let config = NegotiateConfig::new(Box::new(config), packages, HOST.to_owned());
    let name = |context: &Negotiate| {
        context.client_principal().map(|client| format!("{}@{}", client.components().join("/"), client.realm()))
    };

    accept(&mut Negotiate::new_server_authorizing_externally(config)?, name, binding, echo)
}
