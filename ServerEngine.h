#ifndef SERVERENGINE_H
#define SERVERENGINE_H

#include <list>
#include <vector>
#include <mutex>
#include <stdlib.h>
#include <thread>
#include "HPPackServer.h"
#include "YMLConfig.hpp"
#include "UserDBManager.hpp"
#include "SnapShotHelper.hpp"
#include "phmap.h"

class ServerEngine
{
public:
    explicit ServerEngine();
    void LoadConfig(const char* yml);
    void Run();
protected:
    void RegisterServer(const char *ip, unsigned int port);
    void WorkFunc();
    void HandlePackMessage(const Message::PackMessage &msg);
    void HandleLoginRequest(const Message::PackMessage &msg);
    void HandleCommand(const Message::PackMessage &msg);
    void HandleEventLog(const Message::PackMessage &msg);
    void HandleAccountFund(const Message::PackMessage &msg);
    void HandleAccountPosition(const Message::PackMessage &msg);
    void HandleOrderStatus(const Message::PackMessage &msg);
    void HandleOrderRequest(const Message::PackMessage &msg);
    void HandleActionRequest(const Message::PackMessage &msg);
    void HandleRiskReport(const Message::PackMessage &msg);
    void HandleColoStatus(const Message::PackMessage &msg);
    void HandleAppStatus(const Message::PackMessage &msg);
    void HandleFutureMarketData(const Message::PackMessage &msg);
    void HandleStockMarketData(const Message::PackMessage &msg);
    void HandleSpotMarketData(const Message::PackMessage &msg);

    void HandleSnapShotMessage(const Message::PackMessage &msg);
    void HistoryDataReplay();
    void LastHistoryDataReplay();

    void UpdateUserPermissionTable(const Message::PackMessage &msg);
    bool ParseUpdateUserPermissionCommand(const std::string& cmd, std::string& sql, std::string& op, Message::TLoginResponse& rsp);
    static int sqlite3_callback_UserPermission(void *data, int argc, char **argv, char **azColName);
    bool QueryUserPermission();

    void UpdateAppStatusTable();
    static int sqlite3_callback_AppStatus(void *data, int argc, char **argv, char **azColName);
    void CheckAppStatus();

    bool IsTrading()const;
    void CheckTrading();
private:
    HPPackServer* m_HPPackServer;
    Message::PackMessage m_PackMessage;
    Utils::XServerConfig m_XServerConfig;
    bool m_Trading;
    unsigned long m_CurrentTimeStamp;
    int m_OpenTime;
    int m_CloseTime;
    int m_AppCheckTime;
    int m_AppStatusStoreTime;
    std::thread* m_WorkThread;
    static phmap::flat_hash_map<std::string, Message::TLoginResponse,
                                phmap::Hash<std::string>,
                                phmap::EqualTo<std::string>> m_UserPermissionMap;
    UserDBManager* m_UserDBManager;
    static phmap::flat_hash_map<std::string, Message::TAppStatus,
                                phmap::Hash<std::string>,
                                phmap::EqualTo<std::string>> m_AppStatusMap;
    std::vector<Message::PackMessage> m_FutureMarketDataHistoryQueue;
    std::vector<Message::PackMessage> m_StockMarketDataHistoryQueue;
    std::vector<Message::PackMessage> m_SpotMarketDataHistoryQueue;
    std::vector<Message::PackMessage> m_EventgLogHistoryQueue;
    std::vector<Message::PackMessage> m_OrderStatusHistoryQueue;
    std::vector<Message::PackMessage> m_RiskReportHistoryQueue;
    std::vector<Message::PackMessage> m_AccountFundHistoryQueue;
    std::vector<Message::PackMessage> m_AccountPositionHistoryQueue;
    std::vector<Message::PackMessage> m_ColoStatusHistoryQueue;
    std::vector<Message::PackMessage> m_AppStatusHistoryQueue;
    phmap::flat_hash_map<std::string, Message::PackMessage,
                         phmap::Hash<std::string>,
                         phmap::EqualTo<std::string>> m_LastAccountPostionMap; // Account + ":" + Ticker, AccountPostion
    phmap::flat_hash_map<std::string, Message::PackMessage,
                         phmap::Hash<std::string>,
                         phmap::EqualTo<std::string>> m_LastAccountFundMap;// Account, AccountFund
    phmap::flat_hash_map<std::string, Message::PackMessage,
                         phmap::Hash<std::string>,
                         phmap::EqualTo<std::string>> m_LastTickerCancelRiskReportMap;// Product + ":" + Ticker, RiskReport
    phmap::flat_hash_map<std::string, Message::PackMessage,
                         phmap::Hash<std::string>,
                         phmap::EqualTo<std::string>> m_LastLockedAccountRiskReportMap; // Account, RiskReport
    phmap::flat_hash_map<std::string, Message::PackMessage,
                         phmap::Hash<std::string>,
                         phmap::EqualTo<std::string>> m_LastRiskLimitRiskReportMap;// RiskID, RiskReport
    phmap::flat_hash_map<std::string, Message::PackMessage,
                         phmap::Hash<std::string>,
                         phmap::EqualTo<std::string>> m_LastColoStatusMap; // Colo, ColoStatus
    phmap::flat_hash_map<std::string, Message::PackMessage,
                         phmap::Hash<std::string>,
                         phmap::EqualTo<std::string>> m_LastAppStatusMap;// Colo + ":" + AppName + ":" + Account, AppStatus
    phmap::flat_hash_map<std::string, Message::PackMessage,
                         phmap::Hash<std::string>,
                         phmap::EqualTo<std::string>> m_LastFutureMarketDataMap;// Ticker, FutureMarketData
    phmap::flat_hash_map<std::string, Message::PackMessage,
                         phmap::Hash<std::string>,
                         phmap::EqualTo<std::string>> m_LastStockMarketDataMap;// Ticker, StockMarketData
    phmap::flat_hash_map<std::string, Message::PackMessage,
                         phmap::Hash<std::string>,
                         phmap::EqualTo<std::string>> m_LastSpotMarketDataMap;// Ticker, SpotMarketData
    std::string m_SnapShotPath;
    phmap::flat_hash_map<std::string, Message::PackMessage,
                         phmap::Hash<std::string>,
                         phmap::EqualTo<std::string>> m_LastRiskPositionLimitMap;// RiskID + ":" + Account + ":" + "Ticker" + ":" + EngineID
};

#endif // SERVERENGINE_H
