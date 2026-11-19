#ifndef HPPACKSERVER_H
#define HPPACKSERVER_H

#include "HPSocket4C.h"
#include <string>
#include <stdio.h>
#include <string.h>
#include <cstdlib>
#include <vector>
#include <unistd.h>
#include "FMTLogger.hpp"
#include "PackMessage.hpp"
#include "LockFreeQueue.hpp"
#include "phmap.h"
#include <shared_mutex>

struct Connection
{
    HP_Server pSender;
    HP_CONNID dwConnID;
    int ClientType;
    char Colo[16];
    char Account[16];
    char PassWord[16];
    char AppName[32];
    char Plugins[400];
    char Messages[400];
    char UUID[32];
};

class HPPackServer
{
public:
    HPPackServer(const char *ip, unsigned int port);
    virtual ~HPPackServer();
    void Start();
    void Stop();
    void SendData(HP_CONNID dwConnID, const unsigned char *pBuffer, int iLength);
protected:
    static En_HP_HandleResult __stdcall OnAccept(HP_Server pSender, HP_CONNID dwConnID, UINT_PTR soClient);
    static En_HP_HandleResult __stdcall OnSend(HP_Server pSender, HP_CONNID dwConnID, const BYTE *pData, int iLength);
    static En_HP_HandleResult __stdcall OnReceive(HP_Server pSender, HP_CONNID dwConnID, const BYTE *pData, int iLength);
    static En_HP_HandleResult __stdcall OnClose(HP_Server pSender, HP_CONNID dwConnID, En_HP_SocketOperation enOperation, int iErrorCode);
    static En_HP_HandleResult __stdcall OnShutdown(HP_Server pSender);
public:
    static Utils::LockFreeQueue<Message::PackMessage> m_PackMessageQueue;
    typedef phmap::parallel_flat_hash_map<HP_CONNID, Connection,
                                          phmap::Hash<HP_CONNID>,
                                          phmap::EqualTo<HP_CONNID>,
                                          std::allocator<std::pair<const HP_CONNID, Connection>>,
                                          8, std::shared_mutex>
    ConnectionMapT;

    static void AddConnection(const Connection& connection);
    static void AddNewConnection(const Connection& connection);
    static void RemoveConnection(HP_CONNID dwConnID);
    static size_t CountNewConnections();
    static std::vector<Connection> SnapshotNewConnections();
    static void ClearNewConnections();

    template <typename Modifier>
    static bool ModifyConnection(HP_CONNID dwConnID, Modifier&& modifier)
    {
        bool found = false;
        m_sConnections.modify_if(dwConnID, [&](ConnectionMapT::value_type& item) {
            found = true;
            modifier(item.second);
        });
        return found;
    }

    // The visitor runs while the corresponding map shard is read-locked.
    template <typename Visitor>
    static void ForEachConnection(Visitor&& visitor)
    {
        m_sConnections.for_each([&](const ConnectionMapT::value_type& item) {
            visitor(item.second);
        });
    }

private:
    static ConnectionMapT m_sConnections;
    static ConnectionMapT m_newConnections;
    std::string m_ServerIP;
    unsigned int m_ServerPort;
    HP_TcpServer m_pServer;
    HP_TcpServerListener m_pListener;
};

#endif // HPPACKSERVER_H
