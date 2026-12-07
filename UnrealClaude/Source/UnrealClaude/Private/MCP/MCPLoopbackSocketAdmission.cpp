// Copyright Natali Caggiano. All Rights Reserved.
#include "MCPLoopbackSocketAdmission.h"

THIRD_PARTY_INCLUDES_START
#if PLATFORM_WINDOWS
#include "Windows/AllowWindowsPlatformTypes.h"
#include <winsock2.h>
#include <iphlpapi.h>
#include "Windows/HideWindowsPlatformTypes.h"
#elif PLATFORM_LINUX
#include <arpa/inet.h>
#include <dirent.h>
#include <unistd.h>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#elif PLATFORM_MAC
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#endif
THIRD_PARTY_INCLUDES_END

#if PLATFORM_LINUX
namespace
{
bool ReadListeners(const char* Path, bool IPv6, const TSet<uint64>& Inodes, uint32 Port, bool& Found)
{
	std::ifstream Input(Path);
	if (!Input.is_open()) return false;
	std::string Line;
	if (!std::getline(Input, Line)) return false;
	uint32 Count = 0;
	while (std::getline(Input, Line))
	{
		if (++Count > 131072 || Line.size() > 4096) return false;
		std::istringstream Fields(Line);
		std::string Slot, Local, Remote, State, Queues, Timer, Retransmit, Uid, Timeout, Inode;
		if (!(Fields >> Slot >> Local >> Remote >> State >> Queues >> Timer >> Retransmit >> Uid >> Timeout >> Inode)) return false;
		if (State != "0A") continue;
		char* End = nullptr;
		const uint64 SocketInode = std::strtoull(Inode.c_str(), &End, 10);
		if (!End || *End || !Inodes.Contains(SocketInode)) continue;
		const size_t Colon = Local.find(':');
		if (Colon != (IPv6 ? 32 : 8) || Local.size() != Colon + 5) return false;
		const uint32 BoundPort = static_cast<uint32>(std::strtoul(Local.c_str() + Colon + 1, &End, 16));
		if (!End || *End) return false;
		if (BoundPort != Port) continue;
		if (IPv6)
		{
			in6_addr Address{};
			for (int Index = 0; Index < 4; ++Index)
			{
				const std::string Word = Local.substr(Index * 8, 8);
				const uint32 Value = static_cast<uint32>(std::strtoul(Word.c_str(), &End, 16));
				if (!End || *End) return false;
				std::memcpy(Address.s6_addr + Index * 4, &Value, 4);
			}
			if (!IN6_IS_ADDR_LOOPBACK(&Address)) return false;
		}
		else
		{
			const std::string Address = Local.substr(0, 8);
			const uint32 Value = static_cast<uint32>(std::strtoul(Address.c_str(), &End, 16));
			if (!End || *End || Value != htonl(INADDR_LOOPBACK)) return false;
			Found = true;
		}
	}
	return Input.eof();
}
}
#endif

bool IsMCPProcessListenerLoopbackOnly(uint32 Port)
{
	if (Port == 0 || Port > 65535) return false;
	bool Found = false;
#if PLATFORM_WINDOWS
	const DWORD Process = GetCurrentProcessId();
	for (ULONG Family : { AF_INET, AF_INET6 })
	{
		ULONG Size = 0;
		if (GetExtendedTcpTable(nullptr, &Size, FALSE, Family, TCP_TABLE_OWNER_PID_LISTENER, 0) != ERROR_INSUFFICIENT_BUFFER ||
			Size < sizeof(DWORD) || Size > 8 * 1024 * 1024) return false;
		TArray<uint8> Bytes;
		Bytes.SetNumUninitialized(Size);
		if (GetExtendedTcpTable(Bytes.GetData(), &Size, FALSE, Family, TCP_TABLE_OWNER_PID_LISTENER, 0) != NO_ERROR) return false;
		if (Family == AF_INET)
		{
			const MIB_TCPTABLE_OWNER_PID* Table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(Bytes.GetData());
			if (Table->dwNumEntries > (Size - sizeof(DWORD)) / sizeof(MIB_TCPROW_OWNER_PID)) return false;
			for (DWORD Index = 0; Index < Table->dwNumEntries; ++Index)
			{
				const MIB_TCPROW_OWNER_PID& Row = Table->table[Index];
				if (Row.dwOwningPid != Process || ntohs(static_cast<u_short>(Row.dwLocalPort)) != Port) continue;
				if (Row.dwLocalAddr != htonl(INADDR_LOOPBACK)) return false;
				Found = true;
			}
		}
		else
		{
			const MIB_TCP6TABLE_OWNER_PID* Table = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(Bytes.GetData());
			if (Table->dwNumEntries > (Size - sizeof(DWORD)) / sizeof(MIB_TCP6ROW_OWNER_PID)) return false;
			for (DWORD Index = 0; Index < Table->dwNumEntries; ++Index)
			{
				const MIB_TCP6ROW_OWNER_PID& Row = Table->table[Index];
				if (Row.dwOwningPid != Process || ntohs(static_cast<u_short>(Row.dwLocalPort)) != Port) continue;
				for (int Byte = 0; Byte < 16; ++Byte) if (Row.ucLocalAddr[Byte] != (Byte == 15 ? 1 : 0)) return false;
			}
		}
	}
	return Found;
#elif PLATFORM_LINUX
	DIR* Directory = opendir("/proc/self/fd");
	if (!Directory) return false;
	TSet<uint64> Inodes;
	uint32 Count = 0;
	bool Complete = true;
	while (const dirent* Entry = readdir(Directory))
	{
		if (++Count > 65536) { Complete = false; break; }
		char Target[128];
		const ssize_t Size = readlinkat(dirfd(Directory), Entry->d_name, Target, sizeof(Target) - 1);
		if (Size < 10 || Size >= static_cast<ssize_t>(sizeof(Target) - 1)) continue;
		Target[Size] = 0;
		if (std::strncmp(Target, "socket:[", 8) || Target[Size - 1] != ']') continue;
		Target[Size - 1] = 0;
		char* End = nullptr;
		const uint64 Inode = std::strtoull(Target + 8, &End, 10);
		if (End && !*End && Inode) Inodes.Add(Inode);
	}
	closedir(Directory);
	return Complete && ReadListeners("/proc/self/net/tcp", false, Inodes, Port, Found) &&
		ReadListeners("/proc/self/net/tcp6", true, Inodes, Port, Found) && Found;
#elif PLATFORM_MAC
	const int Process = getpid();
	const int Size = proc_pidinfo(Process, PROC_PIDLISTFDS, 0, nullptr, 0);
	if (Size <= 0 || Size > static_cast<int>(65536 * sizeof(proc_fdinfo))) return false;
	TArray<uint8> Buffer;
	Buffer.SetNumUninitialized(Size + 64 * sizeof(proc_fdinfo));
	const int Read = proc_pidinfo(Process, PROC_PIDLISTFDS, 0, Buffer.GetData(), Buffer.Num());
	if (Read <= 0 || Read >= Buffer.Num() || Read % sizeof(proc_fdinfo)) return false;
	const proc_fdinfo* Files = reinterpret_cast<const proc_fdinfo*>(Buffer.GetData());
	for (int Index = 0; Index < Read / static_cast<int>(sizeof(proc_fdinfo)); ++Index)
	{
		if (Files[Index].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
		socket_fdinfo Info{};
		if (proc_pidfdinfo(Process, Files[Index].proc_fd, PROC_PIDFDSOCKETINFO, &Info, sizeof(Info)) != sizeof(Info)) return false;
		if (Info.psi.soi_kind != SOCKINFO_TCP || Info.psi.soi_proto.pri_tcp.tcpsi_state != TSI_S_LISTEN) continue;
		const in_sockinfo& Socket = Info.psi.soi_proto.pri_tcp.tcpsi_ini;
		if (ntohs(static_cast<uint16>(Socket.insi_lport)) != Port) continue;
		if (Info.psi.soi_family == AF_INET)
		{
			if (Socket.insi_laddr.ina_46.i46a_addr4.s_addr != htonl(INADDR_LOOPBACK)) return false;
			Found = true;
		}
		else if (Info.psi.soi_family == AF_INET6)
		{
			if (!IN6_IS_ADDR_LOOPBACK(&Socket.insi_laddr.ina_6)) return false;
		}
		else return false;
	}
	return Found;
#else
	return false;
#endif
}
