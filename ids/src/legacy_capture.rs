use std::{ffi::CString,io,mem,os::unix::io::RawFd};
pub struct Capture(RawFd);
impl Capture {pub fn fd(&self)->RawFd{self.0} pub fn open(name:&str)->io::Result<Self>{let name=CString::new(name).map_err(|_|io::Error::new(io::ErrorKind::InvalidInput,"invalid interface"))?;
// SAFETY: name is NUL terminated; sockaddr is initialized and passed with its exact size.
unsafe{let index=libc::if_nametoindex(name.as_ptr());if index==0{return Err(io::Error::last_os_error());}let proto=0x0003u16.to_be();let fd=libc::socket(libc::AF_PACKET,libc::SOCK_RAW|libc::SOCK_CLOEXEC,proto as i32);if fd<0{return Err(io::Error::last_os_error());}let socket=Self(fd);let mut addr:libc::sockaddr_ll=mem::zeroed();addr.sll_family=libc::AF_PACKET as u16;addr.sll_protocol=proto;addr.sll_ifindex=index as i32;if libc::bind(fd,&addr as *const _ as *const libc::sockaddr,mem::size_of_val(&addr) as libc::socklen_t)<0{return Err(io::Error::last_os_error());}let timeout=libc::timeval{tv_sec:1,tv_usec:0};if libc::setsockopt(fd,libc::SOL_SOCKET,libc::SO_RCVTIMEO,&timeout as *const _ as *const libc::c_void,mem::size_of_val(&timeout) as libc::socklen_t)<0{return Err(io::Error::last_os_error());}Ok(socket)}}
pub fn recv(&self,buf:&mut[u8])->io::Result<usize>{// SAFETY: buffer is writable for exactly buf.len() bytes.
let n=unsafe{libc::recv(self.0,buf.as_mut_ptr().cast(),buf.len(),0)};if n<0{Err(io::Error::last_os_error())}else{Ok(n as usize)}}}
impl Drop for Capture{fn drop(&mut self){unsafe{libc::close(self.0);}}}
