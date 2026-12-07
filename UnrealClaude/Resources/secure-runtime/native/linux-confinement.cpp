// Copyright Natali Caggiano. All Rights Reserved.
#include "confinement-common.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <csignal>
#include <deque>
#include <fcntl.h>
#include <linux/capability.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace kiuc {
namespace {
volatile sig_atomic_t stopped=0;
void stop_signal(int){stopped=1;}
struct Descriptor {
  int value=-1;
  explicit Descriptor(int fd=-1):value(fd){}
  ~Descriptor(){if(value>=0)close(value);}
  Descriptor(const Descriptor&)=delete;Descriptor& operator=(const Descriptor&)=delete;
};
struct Child {
  pid_t pid=-1;int pidfd=-1;bool collected=false;
  ~Child(){
    if(pid>0&&!collected){if(pidfd>=0)syscall(SYS_pidfd_send_signal,pidfd,SIGKILL,nullptr,0);while(waitpid(pid,nullptr,0)<0&&errno==EINTR){}}
    if(pidfd>=0)close(pidfd);
  }
};
void write_map(const char* file,const std::string& text,bool optional=false){
  Descriptor fd(open(file,O_WRONLY|O_CLOEXEC));if(fd.value<0){if(optional&&errno==ENOENT)return;fail("NAMESPACE_MAP");}
  std::size_t offset=0;
  while(offset<text.size()){
    auto count=write(fd.value,text.data()+offset,text.size()-offset);
    if(count<0&&errno==EINTR)continue;if(count<=0)fail("NAMESPACE_MAP");offset+=static_cast<std::size_t>(count);
  }
}
void isolate_network(){
  const uid_t uid=geteuid();const gid_t gid=getegid();
  if(unshare(CLONE_NEWUSER))fail("USER_NAMESPACE");
  write_map("/proc/self/setgroups","deny\n",true);
  // Preserve the user's numerical identity, HOME and credential realm inside the namespace.
  write_map("/proc/self/uid_map",std::to_string(uid)+" "+std::to_string(uid)+" 1\n");
  write_map("/proc/self/gid_map",std::to_string(gid)+" "+std::to_string(gid)+" 1\n");
  // The CLI becomes PID 1 in a private descendant namespace. Its death removes every child,
  // including detached tool processes, without racing recycled host PIDs or process groups.
  if(unshare(CLONE_NEWNET|CLONE_NEWPID))fail("NETWORK_NAMESPACE");
  Descriptor control(socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0));if(control.value<0)fail("LOOPBACK_SOCKET");
  ifreq request{};std::copy_n("lo",3,request.ifr_name);
  if(ioctl(control.value,SIOCGIFFLAGS,&request))fail("LOOPBACK_STATE");
  request.ifr_flags|=IFF_UP;
  if(ioctl(control.value,SIOCSIFFLAGS,&request))fail("LOOPBACK_UP");
  // No network device, route, inherited IP socket or host-network namespace handle is passed to the client.
  for(int capability=0;capability<=CAP_LAST_CAP;++capability)
    if(prctl(PR_CAPBSET_DROP,capability,0,0,0)&&errno!=EINVAL)fail("CAPABILITY_BOUND");
  __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3,0};
  __user_cap_data_struct capabilities[2]{};
  if(syscall(SYS_capset,&header,capabilities)||prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)||prctl(PR_SET_DUMPABLE,0))fail("CAPABILITY_DROP");
}
struct Channel {
  int fd=-1;bool readEnded=false;bool remoteEnded=false;bool writeEnded=false;
  std::deque<std::vector<std::uint8_t>> pending;std::size_t offset=0,queued=0;
  std::chrono::steady_clock::time_point active=std::chrono::steady_clock::now();
};
void close_channel(std::map<std::uint32_t,Channel>& channels,std::uint32_t id){
  auto found=channels.find(id);if(found==channels.end())return;
  close(found->second.fd);channels.erase(found);
}
}
int run_linux_confinement(const Json& boot,Control& control){
  validate_boot(boot);
  const auto executable=absolute_path(string_field(boot,"executable"));
  const auto cwd=absolute_path(string_field(boot,"cwd"));
  require_protected_path(executable,false);
  Descriptor image(open(executable.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW));
  if(image.value<0||sha256_descriptor(image.value)!=string_field(boot,"executableSha256"))fail("CLIENT_PIN");
  unsigned char magic[4];if(pread(image.value,magic,4,0)!=4||magic[0]!=0x7f||magic[1]!='E'||magic[2]!='L'||magic[3]!='F')fail("NATIVE_CLIENT_REQUIRED");
  struct ucred peer{};socklen_t peerLength=sizeof(peer);
  if(getsockopt(control.descriptor(),SOL_SOCKET,SO_PEERCRED,&peer,&peerLength)||peer.uid!=geteuid())fail("CONTROL_PEER");
  const pid_t supervisor=getppid();
  if(prctl(PR_SET_PDEATHSIG,SIGTERM)||getppid()!=supervisor)fail("SUPERVISOR_EXITED");
  struct sigaction action{};action.sa_handler=stop_signal;sigemptyset(&action.sa_mask);
  sigaction(SIGTERM,&action,nullptr);sigaction(SIGINT,&action,nullptr);
  isolate_network();
  Descriptor listener(socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0));
  if(listener.value<0)fail("PROXY_SOCKET");
  sockaddr_in address{};address.sin_family=AF_INET;address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
  if(bind(listener.value,reinterpret_cast<sockaddr*>(&address),sizeof(address))||listen(listener.value,32))fail("PROXY_BIND");
  socklen_t addressLength=sizeof(address);
  if(getsockname(listener.value,reinterpret_cast<sockaddr*>(&address),&addressLength))fail("PROXY_ADDRESS");
  const std::uint16_t port=ntohs(address.sin_port);
  auto environment=boot_environment(boot);enforce_transport_environment(environment,port);
  auto arguments=client_arguments(boot,environment);
  arguments.insert(arguments.begin(),executable.u8string());
  std::vector<char*> argv;for(auto& arg:arguments)argv.push_back(arg.data());argv.push_back(nullptr);
  std::vector<std::string> environmentStorage;for(const auto& pair:environment)environmentStorage.push_back(pair.first+"="+pair.second);
  std::vector<char*> envp;for(auto& pair:environmentStorage)envp.push_back(pair.data());envp.push_back(nullptr);
  int lifetimePipe[2];if(pipe2(lifetimePipe,O_CLOEXEC|O_NONBLOCK))fail("PARENT_CUSTODY");
  Descriptor lifetimeRead(lifetimePipe[0]),lifetimeWrite(lifetimePipe[1]);
  Child child;child.pid=fork();
  if(child.pid<0)fail("CLIENT_FORK");
  if(child.pid==0){
    signal(SIGTERM,SIG_DFL);signal(SIGINT,SIG_DFL);signal(SIGPIPE,SIG_DFL);
    if(getpid()!=1||getppid()!=0||setsid()<0||prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=0||chdir(cwd.c_str()))_exit(125);
    close(lifetimeWrite.value);
    char alive;const auto lifetime=read(lifetimeRead.value,&alive,1);
    if(lifetime>=0||(errno!=EAGAIN&&errno!=EWOULDBLOCK))_exit(125);
    if(image.value!=3&&dup3(image.value,3,O_CLOEXEC)<0)_exit(125);
#ifdef SYS_close_range
    if(syscall(SYS_close_range,4U,~0U,0)!=0)
#endif
    {
      long maximum=sysconf(_SC_OPEN_MAX);if(maximum<0||maximum>1048576)_exit(125);
      for(int fd=4;fd<maximum;++fd)close(fd);
    }
    fexecve(3,argv.data(),envp.data());_exit(126);
  }
  close(lifetimeRead.value);lifetimeRead.value=-1;
  child.pidfd=static_cast<int>(syscall(SYS_pidfd_open,child.pid,0));
  if(child.pidfd<0){int orphanStatus=0;kill(child.pid,SIGKILL);while(waitpid(child.pid,&orphanStatus,0)<0&&errno==EINTR){}child.collected=true;fail("CLIENT_PID_CUSTODY");}
  control.send_json(2,0,{{"schema","ki.unrealclaude.confinement-ready.v1"},{"pid",child.pid},{"proxyPort",port},
    {"platform","linux"},{"isolated",true},{"boundary","linux-network-namespace"}});
  std::map<std::uint32_t,Channel> channels;std::uint32_t nextChannel=1;
  int status=0;const auto started=std::chrono::steady_clock::now();
  try{
    while(!stopped){
      auto collected=waitpid(child.pid,&status,WNOHANG);
      if(collected==child.pid){child.collected=true;break;}
      if(collected<0&&errno!=EINTR)fail("CLIENT_WAIT");
      if(std::chrono::steady_clock::now()-started>std::chrono::hours(2))fail("SESSION_TIME_LIMIT");
      std::vector<pollfd> polls={{control.descriptor(),POLLIN,0},{listener.value,POLLIN,0}};
      std::vector<std::uint32_t> ids;
      for(const auto& pair:channels){short events=pair.second.readEnded?0:POLLIN;if(!pair.second.pending.empty())events|=POLLOUT;
        polls.push_back({pair.second.fd,events,0});ids.push_back(pair.first);}
      int count=poll(polls.data(),polls.size(),100);
      if(count<0&&errno==EINTR)continue;if(count<0)fail("PROXY_POLL");
      if(polls[0].revents&(POLLERR|POLLHUP|POLLNVAL))break;
      if(polls[0].revents&POLLIN){
        auto frame=control.receive();
        if(frame.type==7&&frame.channel==0&&frame.data.empty())break;
        if(frame.channel==0||frame.type<4||frame.type>6)fail("CONTROL_CHANNEL");
        auto found=channels.find(frame.channel);
        if(found!=channels.end()){
          auto& channel=found->second;channel.active=std::chrono::steady_clock::now();
          if(frame.type==4){
            if(channel.remoteEnded||channel.queued+frame.data.size()>1024*1024)fail("CHANNEL_BACKPRESSURE");
            if(!frame.data.empty()){channel.queued+=frame.data.size();channel.pending.push_back(std::move(frame.data));}
          }else if(frame.type==5){if(!frame.data.empty())fail("CONTROL_END");channel.remoteEnded=true;}
          else{if(!frame.data.empty())fail("CONTROL_CLOSE");close_channel(channels,frame.channel);}
        }
      }
      if(polls[1].revents&POLLIN){
        sockaddr_in peerAddress{};socklen_t size=sizeof(peerAddress);
        int accepted=accept4(listener.value,reinterpret_cast<sockaddr*>(&peerAddress),&size,SOCK_NONBLOCK|SOCK_CLOEXEC);
        if(accepted>=0){
          if(channels.size()>=MaxChannels||nextChannel>65536||peerAddress.sin_addr.s_addr!=htonl(INADDR_LOOPBACK))close(accepted);
          else{int yes=1;setsockopt(accepted,IPPROTO_TCP,TCP_NODELAY,&yes,sizeof(yes));
            Channel channel;channel.fd=accepted;auto id=nextChannel++;channels.emplace(id,std::move(channel));control.send(3,id);}
        }else if(errno!=EAGAIN&&errno!=EWOULDBLOCK&&errno!=EINTR)fail("PROXY_ACCEPT");
      }
      for(std::size_t index=0;index<ids.size();++index){
        auto found=channels.find(ids[index]);if(found==channels.end())continue;
        auto& channel=found->second;const auto events=polls[index+2].revents;
        if(events&(POLLERR|POLLNVAL)){control.send(6,ids[index]);close_channel(channels,ids[index]);continue;}
        if(events&(POLLIN|POLLHUP)){
          std::vector<std::uint8_t> bytes(16384);auto size=recv(channel.fd,bytes.data(),bytes.size(),0);
          if(size>0){bytes.resize(static_cast<std::size_t>(size));control.send(4,ids[index],bytes);channel.active=std::chrono::steady_clock::now();}
          else if(size==0){if(!channel.readEnded){channel.readEnded=true;control.send(5,ids[index]);}}
          else if(errno!=EAGAIN&&errno!=EWOULDBLOCK&&errno!=EINTR){control.send(6,ids[index]);close_channel(channels,ids[index]);continue;}
        }
        if((events&POLLOUT)&&!channel.pending.empty()){
          auto& bytes=channel.pending.front();auto size=send(channel.fd,bytes.data()+channel.offset,bytes.size()-channel.offset,MSG_NOSIGNAL);
          if(size>0){channel.offset+=static_cast<std::size_t>(size);channel.queued-=static_cast<std::size_t>(size);channel.active=std::chrono::steady_clock::now();
            if(channel.offset==bytes.size()){channel.pending.pop_front();channel.offset=0;}}
          else if(size<0&&errno!=EAGAIN&&errno!=EWOULDBLOCK&&errno!=EINTR){control.send(6,ids[index]);close_channel(channels,ids[index]);continue;}
        }
        if(channel.remoteEnded&&channel.pending.empty()&&!channel.writeEnded){shutdown(channel.fd,SHUT_WR);channel.writeEnded=true;}
        if((channel.readEnded&&channel.writeEnded)||std::chrono::steady_clock::now()-channel.active>std::chrono::minutes(10)){
          control.send(6,ids[index]);close_channel(channels,ids[index]);}
      }
    }
    // Process completion, Stop and a lost supervisor all remove every descendant and proxy stream.
    if(!child.collected)syscall(SYS_pidfd_send_signal,child.pidfd,SIGKILL,nullptr,0);
    if(!child.collected){while(waitpid(child.pid,&status,0)<0&&errno==EINTR){}child.collected=true;}
    for(const auto& pair:channels)close(pair.second.fd);channels.clear();
    const int code=WIFEXITED(status)?WEXITSTATUS(status):1;
    control.send_json(8,0,{{"code",code},{"signal",WIFSIGNALED(status)?WTERMSIG(status):0}});
    return code;
  }catch(...){for(const auto& pair:channels)close(pair.second.fd);throw;}
}
}
