#include "ServerEngine.h"
#include "fmt/format.h"


phmap::flat_hash_map<std::string, Message::TLoginResponse,
                     phmap::Hash<std::string>,
                     phmap::EqualTo<std::string>> ServerEngine::m_UserPermissionMap;
phmap::flat_hash_map<std::string, Message::TAppStatus,
                     phmap::Hash<std::string>,
                     phmap::EqualTo<std::string>> ServerEngine::m_AppStatusMap;

ServerEngine::ServerEngine()
{
    m_HPPackServer = NULL;
    m_WorkThread = NULL;
    m_UserDBManager = Utils::Singleton<UserDBManager>::GetInstance();
}

void ServerEngine::LoadConfig(const char* yml)
{
    FMTLOG(fmtlog::INF, "ServerEngine::LoadConfig {} start", yml);
    std::string errorBuffer;
    if(Utils::LoadXServerConfig(yml, m_XServerConfig, errorBuffer))
    {
        FMTLOG(fmtlog::INF, "ServerEngine::LoadXServerConfig {} successed", yml);
        m_OpenTime = Utils::getTimeStampMs(m_XServerConfig.OpenTime.c_str());
        m_CloseTime = Utils::getTimeStampMs(m_XServerConfig.CloseTime.c_str());
        m_AppCheckTime = Utils::getTimeStampMs(m_XServerConfig.AppCheckTime.c_str());
        m_AppStatusStoreTime = Utils::getTimeStampMs(m_XServerConfig.AppStatusStoreTime.c_str());

        if(Utils::endWith(m_XServerConfig.BinPath, ".bin"))
        {
            m_SnapShotPath = m_XServerConfig.BinPath;
        }
        else
        {
            m_SnapShotPath = m_XServerConfig.BinPath + "/" + Utils::getCurrentNumberDay() + ".bin";
        }

        bool ret = m_UserDBManager->LoadDataBase(m_XServerConfig.UserDBPath, errorBuffer);
        if(!ret)
        {
            FMTLOG(fmtlog::ERR, "ServerEngine::LoadDataBase {} failed, {}", m_XServerConfig.UserDBPath, errorBuffer);
        }
        else
        {
            // Load Permission
            m_UserDBManager->QueryUserPermission(&ServerEngine::sqlite3_callback_UserPermission, errorBuffer);
            // Load AppStatus
            m_UserDBManager->QueryAppStatus(&ServerEngine::sqlite3_callback_AppStatus, errorBuffer);
        }
    }
    else
    {
        FMTLOG(fmtlog::ERR, "ServerEngine::LoadXServerConfig {} failed, {}", yml, errorBuffer);
    }
}

void ServerEngine::RegisterServer(const char *ip, unsigned int port)
{
    m_HPPackServer = new HPPackServer(ip, port);
    m_HPPackServer->Start();
}

void ServerEngine::Run()
{
    RegisterServer(m_XServerConfig.ServerIP.c_str(), m_XServerConfig.Port);
    sleep(1);
    m_WorkThread = new std::thread(&ServerEngine::WorkFunc, this);
    m_WorkThread->join();
}

void ServerEngine::WorkFunc()
{
    // 发送EventLog
    memset(&m_PackMessage, 0, sizeof(m_PackMessage));
    m_PackMessage.MessageType = Message::EMessageType::EEventLog;
    m_PackMessage.EventLog.Level = Message::EEventLogLevel::EINFO;
    strncpy(m_PackMessage.EventLog.App, "XServer", sizeof(m_PackMessage.EventLog.App));
    fmt::format_to_n(m_PackMessage.EventLog.Event, sizeof(m_PackMessage.EventLog.Event), 
                    "XServer Start, listen:{}:{}",
                    m_XServerConfig.ServerIP, m_XServerConfig.Port);
    strncpy(m_PackMessage.EventLog.UpdateTime, Utils::getCurrentTimeUs(), sizeof(m_PackMessage.EventLog.UpdateTime));
    HandleEventLog(m_PackMessage);
    // Load Snap Shot
    if(m_XServerConfig.SnapShot)
    {
        std::vector<Message::PackMessage> items;
        if(Utils::SnapShotHelper<Message::PackMessage>::LoadSnapShot(m_SnapShotPath, items))
        {
            FMTLOG(fmtlog::INF, "ServerEngine::LoadSnapShot {} successed, SnapShot number:{}", m_SnapShotPath, items.size());
            for (size_t i = 0; i < items.size(); i++)
            {
                memcpy(&m_PackMessage, &items.at(i), sizeof(m_PackMessage));
                HandleSnapShotMessage(m_PackMessage);
            }
        }
        else
        {
            FMTLOG(fmtlog::WRN, "ServerEngine::LoadSnapShot {} failed", m_SnapShotPath);
        }
    }

    FMTLOG(fmtlog::INF, "ServerEngine::Run start to handle message");
    while (true)
    {
        CheckTrading();
        memset(&m_PackMessage, 0, sizeof(m_PackMessage));
        while(m_HPPackServer->m_PackMessageQueue.Pop(m_PackMessage))
        {
            if(m_XServerConfig.SnapShot)
            {
                int retCode = Utils::SnapShotHelper<Message::PackMessage>::WriteData(m_SnapShotPath, m_PackMessage);
                FMTLOG(fmtlog::DBG, "ServerEngine::SnapShotHelper::WriteData result:{}", retCode);
            }
            HandlePackMessage(m_PackMessage);
        }
        // History Data Replay 
        HistoryDataReplay();
        // Check App Status when 09:20:00
        CheckAppStatus();
        // Update AppStatus to SQLite when 15:20:00
        UpdateAppStatusTable();
    }
}

void ServerEngine::HandlePackMessage(const Message::PackMessage &msg)
{
    unsigned int type = msg.MessageType;
    switch (type)
    {
    case Message::ELoginRequest:
        HandleLoginRequest(msg);
        break;
    case Message::ECommand:
        HandleCommand(msg);
        break;
    case Message::EEventLog:
        HandleEventLog(msg);
        break;
    case Message::EAccountFund:
        HandleAccountFund(msg);
        break;
    case Message::EAccountPosition:
        HandleAccountPosition(msg);
        break;
    case Message::EOrderStatus:
        HandleOrderStatus(msg);
        break;
    case Message::EOrderRequest:
        HandleOrderRequest(msg);
        break;
    case Message::EActionRequest:
        HandleActionRequest(msg);
        break;
    case Message::ERiskReport:
        HandleRiskReport(msg);
        break;
    case Message::EColoStatus:
        HandleColoStatus(msg);
        break;
    case Message::EAppStatus:
        HandleAppStatus(msg);
        break;
    case Message::EFutureMarketData:
        HandleFutureMarketData(msg);
        break;
    case Message::EStockMarketData:
        HandleStockMarketData(msg);
        break;
    case Message::ESpotMarketData:
        HandleSpotMarketData(msg);
        break;
    default:
        FMTLOG(fmtlog::WRN, "ServerEngine::HandlePackMessage unkown message type:{:#X}", msg.MessageType);
        break;
    }
}

void ServerEngine::HandleLoginRequest(const Message::PackMessage &msg)
{
    if(Message::EClientType::EXMONITOR != msg.LoginRequest.ClientType)
        return;
    std::string Account = msg.LoginRequest.Account;
    auto it = m_UserPermissionMap.find(Account);
    if(m_UserPermissionMap.end() != it)
    {
        std::string Plugins = it->second.Plugins;
        std::string errorString;
        Connection loginConnection = {};
        bool found = false;
        m_HPPackServer->ForEachConnection([&](const Connection& connection) {
            if (found)
            {
                return;
            }
            if (Utils::equalWith(Account, connection.Account))
            {
                loginConnection = connection;
                found = true;
            }
            else
            {
                errorString = "Account or UUID not matched.";
            }
        });
        if (found)
        {
            if (Utils::equalWith(msg.LoginRequest.PassWord, it->second.PassWord))
            {
                it->second.ErrorID = 0;
                strncpy(it->second.ErrorMsg, "Login Successed.", sizeof(it->second.ErrorMsg));
            }
            else
            {
                {
                    // send LoginResponse
                    Message::PackMessage message;
                    memset(&message, 0, sizeof(message));
                    message.MessageType = Message::EMessageType::ELoginResponse;
                    it->second.ErrorID = 0X1000;
                    auto result = fmt::format_to_n(it->second.ErrorMsg, sizeof(it->second.ErrorMsg) - 1,
                                                   "Login Failed, Invalid PassWord:{}", msg.LoginRequest.PassWord);
                    *result.out = '\0';
                    memcpy(&message.LoginResponse, &it->second, sizeof(message.LoginResponse));
                    m_HPPackServer->SendData(loginConnection.dwConnID, (const unsigned char*)&message, sizeof(message));
                }
                {
                    char errorString[256] = {0};
                    auto result = fmt::format_to_n(errorString, sizeof(errorString) - 1,
                                                   "{} Login Failed, PassWord Invalid:{}", Account, msg.LoginRequest.PassWord);
                    *result.out = '\0';
                    Message::PackMessage message;
                    memset(&message, 0, sizeof(message));
                    message.MessageType = Message::EMessageType::EEventLog;
                    message.EventLog.Level = Message::EEventLogLevel::EERROR;
                    strncpy(message.EventLog.App, "XServer", sizeof(message.EventLog.App));
                    strncpy(message.EventLog.Event, errorString, sizeof(message.EventLog.Event));
                    strncpy(message.EventLog.UpdateTime, Utils::getCurrentTimeUs(), sizeof(message.EventLog.UpdateTime));
                    m_HPPackServer->SendData(loginConnection.dwConnID, (const unsigned char*)&message, sizeof(message));
                    FMTLOG(fmtlog::WRN, "{} Login Failed, PassWord Invalid:{}", Account, msg.LoginRequest.PassWord);
                }
                return;
            }
            if(Utils::equalWith(loginConnection.Account, "root") || Utils::equalWith(loginConnection.Account, "admin"))
            {
                if(Plugins.find(PLUGIN_PERMISSION) == std::string::npos)
                {
                    if(Plugins.length() > 0)
                    {
                        Plugins += "|";
                    }
                    Plugins += PLUGIN_PERMISSION;
                }
            }
            strncpy(it->second.Plugins, Plugins.c_str(), sizeof(it->second.Plugins));
            bool modified = m_HPPackServer->ModifyConnection(loginConnection.dwConnID, [&](Connection& connection) {
                strncpy(connection.Plugins, Plugins.c_str(), sizeof(connection.Plugins));
                strncpy(connection.Messages, it->second.Messages, sizeof(connection.Messages));
                loginConnection = connection;
            });
            if (modified)
            {
                // add new connection
                m_HPPackServer->AddNewConnection(loginConnection);
                {
                    // send LoginResponse
                    Message::PackMessage message;
                    memset(&message, 0, sizeof(message));
                    message.MessageType = Message::EMessageType::ELoginResponse;
                    memcpy(&message.LoginResponse, &it->second, sizeof(message.LoginResponse));
                    m_HPPackServer->SendData(loginConnection.dwConnID, (const unsigned char*)&message, sizeof(message));
                }
                if(Utils::equalWith(loginConnection.Account, "root") || Utils::equalWith(loginConnection.Account, "admin"))
                {
                    for (auto it3 = m_UserPermissionMap.begin(); it3 != m_UserPermissionMap.end(); it3++)
                    {
                        Message::PackMessage message;
                        memset(&message, 0, sizeof(message));
                        message.MessageType = Message::EMessageType::ELoginResponse;
                        memcpy(&message.LoginResponse, &it3->second, sizeof(message.LoginResponse));
                        m_HPPackServer->SendData(loginConnection.dwConnID, (const unsigned char*)&message, sizeof(message));
                        FMTLOG(fmtlog::INF, "ServerEngine::HandleLoginRequest UserName:{} Role:{} Plugins:{}",
                                it3->second.Account, it3->second.Role, it3->second.Plugins);
                    }
                }
            }
        }
        FMTLOG(fmtlog::INF, "ServerEngine::HandleLoginRequest new Connection, Account:{} UUID:{} newConnections:{} errorMsg:{}",
                msg.LoginRequest.Account, msg.LoginRequest.UUID, m_HPPackServer->CountNewConnections(), errorString);
    }
    else
    {
        FMTLOG(fmtlog::WRN, "ServerEngine::HandleLoginRequest UserName:{} not Found ,mapSize:{}", Account, m_UserPermissionMap.size());
    }
}

void ServerEngine::HandleCommand(const Message::PackMessage &msg)
{
    // Handle UserPermission
    if(Message::ECommandType::EUPDATE_USERPERMISSION == msg.Command.CmdType)
    {
        // Update UserPermission Table
        UpdateUserPermissionTable(msg);
        FMTLOG(fmtlog::INF, "ServerEngine::HandleCommand Update UserPermission Table:{}", msg.Command.Command);
    }
    // forward to XWatcher
    else if(Message::ECommandType::EUPDATE_RISK_LIMIT == msg.Command.CmdType 
            || Message::ECommandType::EDELETE_RISK_LIMIT == msg.Command.CmdType
            || Message::ECommandType::EUPDATE_RISK_POSITION_LIMIT == msg.Command.CmdType
            || Message::ECommandType::EDELETE_RISK_POSITION_LIMIT == msg.Command.CmdType
            || Message::ECommandType::EUPDATE_RISK_ACCOUNT_LOCKED == msg.Command.CmdType
            || Message::ECommandType::EDELETE_RISK_ACCOUNT_LOCKED == msg.Command.CmdType)
    {
        m_HPPackServer->ForEachConnection([&](const Connection& connection) {
            std::string Colo = connection.Colo;
            if(Message::EClientType::EXWATCHER == connection.ClientType && Colo == msg.Command.Colo)
            {
                m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&msg, sizeof(msg));
                FMTLOG(fmtlog::INF, "ServerEngine::HandleCommand Send Data to Connection:{} Colo:{}, Account:{}, MessgeType:{:#X}",
                        connection.dwConnID, Colo, connection.Account, msg.MessageType);
            }
        });
    }
    // forward to XWatcher
    else if(Message::ECommandType::EKILL_APP == msg.Command.CmdType || Message::ECommandType::ESTART_APP == msg.Command.CmdType)
    {
        m_HPPackServer->ForEachConnection([&](const Connection& connection) {
            std::string Colo = connection.Colo;
            if (Message::EClientType::EXWATCHER == connection.ClientType && Colo == msg.Command.Colo)
            {
                m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&msg, sizeof(msg));
                FMTLOG(fmtlog::INF, "ServerEngine::HandleCommand Send Data to Connection:{} Colo:{}, Account:{}, MessgeType:{:#X}",
                        connection.dwConnID, Colo, connection.Account, msg.MessageType);
            }
        });
    }
    // forward to XWatcher
    else if(Message::ECommandType::ETRANSFER_FUND_IN == msg.Command.CmdType 
            || Message::ECommandType::ETRANSFER_FUND_OUT == msg.Command.CmdType
            || Message::ECommandType::EREPAY_MARGIN_DIRECT == msg.Command.CmdType)
    {
        m_HPPackServer->ForEachConnection([&](const Connection& connection) {
            std::string Colo = connection.Colo;
            if (Message::EClientType::EXWATCHER == connection.ClientType && Colo == msg.Command.Colo)
            {
                m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&msg, sizeof(msg));
                FMTLOG(fmtlog::INF, "ServerEngine::HandleCommand Send Data to Connection:{} Colo:{}, Account:{}, MessgeType:{:#X}",
                        connection.dwConnID, Colo, connection.Account, msg.MessageType);
            }
        });
    }
}

void ServerEngine::HandleEventLog(const Message::PackMessage &msg)
{
    m_EventgLogHistoryQueue.push_back(msg);

    // forward to monitor
    m_HPPackServer->ForEachConnection([&](const Connection& connection) {
        std::string Messages = connection.Messages;
        if(Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_EVENTLOG) != std::string::npos)
        {
            m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&msg, sizeof(msg));
            FMTLOG(fmtlog::DBG, "ServerEngine::HandleEventLog Send Data to Connection:{} successed, Account:{}, Messages:{}, MessgeType:{:#X}",
                    connection.dwConnID, connection.Account, Messages, msg.MessageType);
        }
    });
}

void ServerEngine::HandleAccountFund(const Message::PackMessage &msg)
{
    m_AccountFundHistoryQueue.push_back(msg);
    std::string Account = msg.AccountFund.Account;
    m_LastAccountFundMap[Account] = msg;
    // forward to monitor
    m_HPPackServer->ForEachConnection([&](const Connection& connection) {
        std::string Messages = connection.Messages;
        if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_ACCOUNTFUND) != std::string::npos)
        {
            m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&msg, sizeof(msg));
            FMTLOG(fmtlog::DBG, "ServerEngine::HandleAccountFund Send Data to Connection:{} successed, Account:{}, Messages:{}, MessgeType:{:#X}",
                    connection.dwConnID, connection.Account, Messages, msg.MessageType);
        }
    });
}

void ServerEngine::HandleAccountPosition(const Message::PackMessage &msg)
{
    m_AccountPositionHistoryQueue.push_back(msg);
    std::string Account = msg.AccountPosition.Account;
    std::string Ticker = msg.AccountPosition.Ticker;
    std::string Key = Account + ":" + Ticker;
    m_LastAccountPostionMap[Key] = msg;
    // forward to monitor
    m_HPPackServer->ForEachConnection([&](const Connection& connection) {
        std::string Messages = connection.Messages;
        if(Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_ACCOUNTPOSITION) != std::string::npos)
        {
            m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&msg, sizeof(msg));
            FMTLOG(fmtlog::DBG, "ServerEngine::HandleAccountPosition Send Data to Connection:{} successed, Account:{}, Messages:{}, MessgeType:{:#X}",
                    connection.dwConnID, connection.Account, Messages, msg.MessageType);
        }
    });
}

void ServerEngine::HandleOrderStatus(const Message::PackMessage &msg)
{

    m_OrderStatusHistoryQueue.push_back(msg);
    // forward to monitor
    m_HPPackServer->ForEachConnection([&](const Connection& connection) {
        std::string Messages = connection.Messages;
        if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_ORDERSTATUS) != std::string::npos)
        {
            m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&msg, sizeof(msg));
            FMTLOG(fmtlog::DBG, "ServerEngine::HandleOrderStatus Send Data to Connection:{} successed, Account:{}, Messages:{}, MessgeType:{:#X}",
                    connection.dwConnID, connection.Account, Messages, msg.MessageType);
        }
    });
}

void ServerEngine::HandleOrderRequest(const Message::PackMessage &msg)
{
    // forward to XWatcher
    m_HPPackServer->ForEachConnection([&](const Connection& connection) {
        std::string Colo = connection.Colo;
        if(Message::EClientType::EXWATCHER == connection.ClientType && Colo == msg.OrderRequest.Colo)
        {
            m_HPPackServer->SendData(connection.dwConnID, reinterpret_cast<const unsigned char*>(&msg), sizeof(msg));
            FMTLOG(fmtlog::INF, "ServerEngine::HandleOrderRequest send Order Request to connection:{} Colo:{} Account:{}", 
                    connection.dwConnID, Colo, connection.Account);
        }
        else if(Message::EClientType::EHFTRADER == connection.ClientType && Colo == msg.OrderRequest.Colo)
        {
            m_HPPackServer->SendData(connection.dwConnID, reinterpret_cast<const unsigned char*>(&msg), sizeof(msg));
            FMTLOG(fmtlog::INF, "ServerEngine::HandleOrderRequest send Order Request to HFTrader connection:{} Colo:{} Account:{}", 
                    connection.dwConnID, Colo, connection.Account);
        }
    });
}

void ServerEngine::HandleActionRequest(const Message::PackMessage &msg)
{
    // forward to XWatcher
    m_HPPackServer->ForEachConnection([&](const Connection& connection) {
        std::string Colo = connection.Colo;
        if(Message::EClientType::EXWATCHER == connection.ClientType && Colo == msg.OrderRequest.Colo)
        {
            m_HPPackServer->SendData(connection.dwConnID, reinterpret_cast<const unsigned char*>(&msg), sizeof(msg));
            FMTLOG(fmtlog::INF, "ServerEngine::HandleActionRequest send Action Request to connection:{} Colo:{} Account:{}", 
                    connection.dwConnID, Colo, connection.Account);
        }
        else if(Message::EClientType::EHFTRADER == connection.ClientType && Colo == msg.OrderRequest.Colo)
        {
            m_HPPackServer->SendData(connection.dwConnID, reinterpret_cast<const unsigned char*>(&msg), sizeof(msg));
            FMTLOG(fmtlog::INF, "ServerEngine::HandleActionRequest send Action Request to HFTrader connection:{} Colo:{} Account:{}", 
                    connection.dwConnID, Colo, connection.Account);
        }
    });
}

void ServerEngine::HandleRiskReport(const Message::PackMessage &msg)
{
    m_RiskReportHistoryQueue.push_back(msg);
    switch (msg.RiskReport.ReportType)
    {
        case Message::ERiskReportType::ERISK_LIMIT:
        {
            std::string RiskID = msg.RiskReport.RiskID;
            std::string Account = msg.RiskReport.Account;
            std::string Ticker = msg.RiskReport.Ticker;
            std::string key = RiskID + ":" + Account + ":" + Ticker;
            m_LastRiskLimitRiskReportMap[key] = msg;
        }
        break;
        case Message::ERiskReportType::ERISK_POSITION_LIMIT:
        {
            std::string RiskID = msg.RiskReport.RiskID;
            std::string Account = msg.RiskReport.Account;
            std::string Ticker = msg.RiskReport.Ticker;
            std::string EngineID = std::to_string(msg.RiskReport.EngineID);
            std::string Key = RiskID + ":" + Account + ":" + Ticker + ":" + EngineID;
            m_LastRiskPositionLimitMap[Key] = msg;
        }
        break;
        case Message::ERiskReportType::ERISK_ACCOUNT_LOCKED:
        {
            std::string RiskID = msg.RiskReport.RiskID;
            std::string Account = msg.RiskReport.Account;
            std::string Ticker = msg.RiskReport.Ticker;
            std::string Key = RiskID + ":" + Account + ":" + Ticker;
            m_LastLockedAccountRiskReportMap[Key] = msg;
        }
        break;
        default:
            FMTLOG(fmtlog::WRN, "ServerEngine::HandleRiskReport unkown ReportType:{}", msg.RiskReport.ReportType);
            break;
    }

    // forward to monitor
    m_HPPackServer->ForEachConnection([&](const Connection& connection) {
        std::string Messages = connection.Messages;
        if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_RISKREPORT) != std::string::npos)
        {
            m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&msg, sizeof(msg));
            FMTLOG(fmtlog::DBG, "ServerEngine::HandleRiskReport Send Data to Connection:{} successed, Account:{}, Messages:{}, MessgeType:{:#X}",
                    connection.dwConnID, connection.Account, Messages, msg.MessageType);
        }
    });
}

void ServerEngine::HandleColoStatus(const Message::PackMessage &msg)
{
    m_ColoStatusHistoryQueue.push_back(msg);
    std::string Colo = msg.ColoStatus.Colo;
    m_LastColoStatusMap[Colo] = msg;
    // forward to monitor
    m_HPPackServer->ForEachConnection([&](const Connection& connection) {
        std::string Messages = connection.Messages;
        if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_COLOSTATUS) != std::string::npos)
        {
            m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&msg, sizeof(msg));
            FMTLOG(fmtlog::DBG, "ServerEngine::HandleColoStatus Send Data to Connection:{} successed, Account:{}, Messages:{}, MessgeType:{:#X}",
                    connection.dwConnID, connection.Account, Messages, msg.MessageType);
        }
    });
}

void ServerEngine::HandleAppStatus(const Message::PackMessage &msg)
{
    m_AppStatusHistoryQueue.push_back(msg);
    std::string Colo = msg.AppStatus.Colo;
    std::string AppName = msg.AppStatus.AppName;
    std::string Account = msg.AppStatus.Account;
    std::string Key = Colo + ":" + AppName + ":" + Account;
    m_LastAppStatusMap[Key] = msg;
    m_AppStatusMap[Key] = msg.AppStatus;
    // forward to monitor
    m_HPPackServer->ForEachConnection([&](const Connection& connection) {
        std::string Messages = connection.Messages;
        if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_APPSTATUS) != std::string::npos)
        {
            m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&msg, sizeof(msg));
            FMTLOG(fmtlog::DBG, "ServerEngine::HandleAppStatus Send Data to Connection:{} successed, Account:{}, Messages:{}, MessgeType:{:#X}",
                    connection.dwConnID, connection.Account, Messages, msg.MessageType);
        }
    });
}

void ServerEngine::HandleFutureMarketData(const Message::PackMessage &msg)
{
    m_FutureMarketDataHistoryQueue.push_back(msg);
    // update last Future Market Data
    if(msg.FutureMarketData.Tick > -1)
    {
        m_LastFutureMarketDataMap[msg.FutureMarketData.Ticker] = msg;
    }
    // forward to monitor
    m_HPPackServer->ForEachConnection([&](const Connection& connection) {
        std::string Messages = connection.Messages;
        if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_FUTUREMARKET) != std::string::npos)
        {
            m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&msg, sizeof(msg));
            FMTLOG(fmtlog::DBG, "ServerEngine::HandleFutureMarketData Send Data to Connection:{} successed, Account:{}, Messages:{}, MessgeType:{:#X}",
                    connection.dwConnID, connection.Account, Messages, msg.MessageType);
        }
        else if (Message::EClientType::EXDATAPLAYER == connection.ClientType)
        {
            m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&msg, sizeof(msg));
            FMTLOG(fmtlog::DBG, "ServerEngine::HandleFutureMarketData Send Data to Connection:{} successed, Account:{}, Messages:{}, MessgeType:{:#X}",
                    connection.dwConnID, connection.Account, Messages, msg.MessageType);
        }
    });
}

void ServerEngine::HandleStockMarketData(const Message::PackMessage &msg)
{
    m_StockMarketDataHistoryQueue.push_back(msg);
    // update last Stock Market Data
    if(msg.StockMarketData.Tick > -1)
    {
        m_LastStockMarketDataMap[msg.StockMarketData.Ticker] = msg;
    }
    // forward to monitor
    m_HPPackServer->ForEachConnection([&](const Connection& connection) {
        std::string Messages = connection.Messages;
        if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_STOCKMARKET) != std::string::npos)
        {
            m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&msg, sizeof(msg));
            FMTLOG(fmtlog::DBG, "ServerEngine::HandleStockMarketData Send Data to Connection:{} successed, Account:{}, Messages:{}, MessgeType:{:#X}",
                    connection.dwConnID, connection.Account, Messages, msg.MessageType);
        }
    });
}

void ServerEngine::HandleSpotMarketData(const Message::PackMessage &msg)
{
    m_SpotMarketDataHistoryQueue.push_back(msg);
    // update last Stock Market Data
    if(msg.SpotMarketData.Tick > -1)
    {
        m_LastSpotMarketDataMap[msg.SpotMarketData.Ticker] = msg;
    }
    // forward to monitor
    m_HPPackServer->ForEachConnection([&](const Connection& connection) {
        std::string Messages = connection.Messages;
        if(Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_SPOTMARKET) != std::string::npos)
        {
            m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&msg, sizeof(msg));
            FMTLOG(fmtlog::DBG, "ServerEngine::HandleSpotMarketData Send Data to Connection:{} successed, Account:{}, Messages:{}, MessgeType:{:#X}",
                    connection.dwConnID, connection.Account, Messages, msg.MessageType);
        }
        else if(Message::EClientType::EXWATCHER == connection.ClientType)
        {
            m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&msg, sizeof(msg));
            FMTLOG(fmtlog::DBG, "ServerEngine::HandleSpotMarketData Send Data to Connection:{} successed, Account:{}, Messages:{}, MessgeType:{:#X}",
                    connection.dwConnID, connection.Account, Messages, msg.MessageType);
        }
        else if (Message::EClientType::EXDATAPLAYER == connection.ClientType)
        {
            m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&msg, sizeof(msg));
            FMTLOG(fmtlog::DBG, "ServerEngine::HandleSpotMarketData Send Data to Connection:{} successed, Account:{}, Messages:{}, MessgeType:{:#X}",
                    connection.dwConnID, connection.Account, Messages, msg.MessageType);
        }
    });
}

void ServerEngine::HandleSnapShotMessage(const Message::PackMessage &msg)
{
    unsigned int type = msg.MessageType;
    switch (type)
    {
    case Message::EMessageType::EEventLog:
        m_EventgLogHistoryQueue.push_back(msg);
        break;
    case Message::EMessageType::EAccountFund:
    {
        std::string Account = msg.AccountFund.Account;
        m_LastAccountFundMap[Account] = msg;
        m_AccountFundHistoryQueue.push_back(msg);
    }
    break;
    case Message::EMessageType::EAccountPosition:
    {
        std::string Account = msg.AccountPosition.Account;
        std::string Ticker = msg.AccountPosition.Ticker;
        std::string Key = Account + ":" + Ticker;
        m_LastAccountPostionMap[Key] = msg;
        m_AccountPositionHistoryQueue.push_back(msg);
    }
    break;
    case Message::EMessageType::EOrderStatus:
        m_OrderStatusHistoryQueue.push_back(msg);
        break;
    case Message::EMessageType::ERiskReport:
    {
        m_RiskReportHistoryQueue.push_back(msg);
        switch (msg.RiskReport.ReportType)
        {
            case Message::ERiskReportType::ERISK_LIMIT:
            {
                std::string RiskID = msg.RiskReport.RiskID;
                std::string Account = msg.RiskReport.Account;
                std::string Ticker = msg.RiskReport.Ticker;
                std::string key = RiskID + ":" + Account + ":" + Ticker;
                m_LastRiskLimitRiskReportMap[key] = msg;
            }
            break;
            case Message::ERiskReportType::ERISK_POSITION_LIMIT:
            {
                std::string RiskID = msg.RiskReport.RiskID;
                std::string Account = msg.RiskReport.Account;
                std::string Ticker = msg.RiskReport.Ticker;
                std::string EngineID = std::to_string(msg.RiskReport.EngineID);
                std::string Key = RiskID + ":" + Account + ":" + Ticker + ":" + EngineID;
                m_LastRiskPositionLimitMap[Key] = msg;
            }
            break;
            case Message::ERiskReportType::ERISK_ACCOUNT_LOCKED:
            {
                std::string RiskID = msg.RiskReport.RiskID;
                std::string Account = msg.RiskReport.Account;
                std::string Ticker = msg.RiskReport.Ticker;
                std::string key = RiskID + ":" + Account + ":" + Ticker;
                m_LastLockedAccountRiskReportMap[key] = msg;
            }
            break;
        }
        break;
    }
    case Message::EMessageType::EColoStatus:
    {
        std::string Colo = msg.ColoStatus.Colo;
        m_LastColoStatusMap[Colo] = msg;
        m_ColoStatusHistoryQueue.push_back(msg);
        break;
    }
    case Message::EMessageType::EAppStatus:
    {
        std::string Colo = msg.AppStatus.Colo;
        std::string AppName = msg.AppStatus.AppName;
        std::string Account = msg.AppStatus.Account;
        std::string Key = Colo + ":" + AppName + ":" + Account;
        m_LastAppStatusMap[Key] = msg;
        m_AppStatusMap[Key] = msg.AppStatus;
        m_AppStatusHistoryQueue.push_back(msg);
        break;
    }
    case Message::EMessageType::EFutureMarketData:
    {
        m_FutureMarketDataHistoryQueue.push_back(msg);
        m_LastFutureMarketDataMap[msg.FutureMarketData.Ticker] = msg;
        break;
    }
    case Message::EMessageType::EStockMarketData:
    {
        m_StockMarketDataHistoryQueue.push_back(msg);
        m_LastStockMarketDataMap[msg.StockMarketData.Ticker] = msg;
        break;
    }
    case Message::EMessageType::ESpotMarketData:
    {
        m_SpotMarketDataHistoryQueue.push_back(msg);
        m_LastSpotMarketDataMap[msg.SpotMarketData.Ticker] = msg;
        break;
    }
    default:
        FMTLOG(fmtlog::WRN, "ServerEngine::HandleSnapShotMessage UnKown Message type:{:#X}", msg.MessageType);
        break;
    }
}

void ServerEngine::HistoryDataReplay()
{
    if(m_CurrentTimeStamp % 10000 == 0)
    {
        FMTLOG(fmtlog::INF, "ServerEngine::HistoryDataReplay FutureMarketData:{} StockMarketData:{} SpotMarketData:{} EventgLog:{} "
                            "OrderStatus:{} AccountFund:{} AccountPosition:{} RiskReport:{} ColoStatus:{} AppStatus:{}",
                m_FutureMarketDataHistoryQueue.size(), m_StockMarketDataHistoryQueue.size(), m_SpotMarketDataHistoryQueue.size(), m_EventgLogHistoryQueue.size(), 
                m_OrderStatusHistoryQueue.size(), m_AccountFundHistoryQueue.size(), m_AccountPositionHistoryQueue.size(), m_RiskReportHistoryQueue.size(), 
                m_ColoStatusHistoryQueue.size(), m_AppStatusHistoryQueue.size());
        usleep(1000);
    }
    // Trading Section
    if(IsTrading())
    {
        LastHistoryDataReplay();
        return;
    }
    if(m_CurrentTimeStamp % 5000 == 0 && m_HPPackServer->CountNewConnections() > 0)
    {
        FMTLOG(fmtlog::INF, "ServerEngine::HistoryDataReplay History Data Replay Start FutureMarketData:{} StockMarketData:{} "
                            "SpotMarketData:{} EventgLog:{} OrderStatus:{} AccountFund:{} AccountPosition:{} RiskReport:{} ColoStatus:{} AppStatus:{}",
                m_FutureMarketDataHistoryQueue.size(), m_StockMarketDataHistoryQueue.size(), m_SpotMarketDataHistoryQueue.size(), m_EventgLogHistoryQueue.size(), 
                m_OrderStatusHistoryQueue.size(), m_AccountFundHistoryQueue.size(), m_AccountPositionHistoryQueue.size(), m_RiskReportHistoryQueue.size(), 
                m_ColoStatusHistoryQueue.size(), m_AppStatusHistoryQueue.size());
        unsigned int start = Utils::getTimeMs();
        long EventgLogCount = 0;
        long OrderStatusCount = 0;
        long FutureMarketDataCount = 0;
        long StockMarketDataCount = 0;
        long SpotMarketDataCount = 0;
        long RiskReportCount = 0;
        while (true)
        {
            static std::vector<Message::PackMessage> bufferQueue;
            while(m_HPPackServer->m_PackMessageQueue.Pop(m_PackMessage))
            {
                if(m_PackMessage.MessageType == Message::EMessageType::ELoginRequest)
                {
                    HandleLoginRequest(m_PackMessage);
                }
                else
                {
                    bufferQueue.push_back(m_PackMessage);
                }
            }
            // 非交易时段，可能造成消息乱序
            for(size_t i = 0; i < bufferQueue.size(); i++)
            {
                while(!m_HPPackServer->m_PackMessageQueue.Push(bufferQueue.at(i)));
            }
            bufferQueue.clear();

            std::vector<Connection> newConnections = m_HPPackServer->SnapshotNewConnections();
            if(newConnections.empty())
                break;
            // EventLog Replay
            for (int i = EventgLogCount; i < m_EventgLogHistoryQueue.size(); i++)
            {
                for (const Connection& connection : newConnections)
                {
                    std::string Messages = connection.Messages;
                    if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_EVENTLOG) != std::string::npos)
                    {
                        m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&(m_EventgLogHistoryQueue.at(i)),
                                             sizeof(m_EventgLogHistoryQueue.at(i)));
                    }
                }
                EventgLogCount++;
                usleep(2*1000);
                if(EventgLogCount % 100 == 0)
                    break;
            }
            // OrderStatus Replay
            for (int i = OrderStatusCount; i < m_OrderStatusHistoryQueue.size(); i++)
            {
                for (const Connection& connection : newConnections)
                {
                    std::string Messages = connection.Messages;
                    if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_ORDERSTATUS) != std::string::npos)
                    {
                        m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&(m_OrderStatusHistoryQueue.at(i)),
                                             sizeof(m_OrderStatusHistoryQueue.at(i)));
                    }
                }
                OrderStatusCount++;
                usleep(2*1000);
                if(OrderStatusCount % 100 == 0)
                    break;
            }

            // Future Market Data Replay
            for (int i = FutureMarketDataCount; FutureMarketDataCount < m_FutureMarketDataHistoryQueue.size(); i++)
            {
                for (const Connection& connection : newConnections)
                {
                    std::string Messages = connection.Messages;
                    if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_FUTUREMARKET) != std::string::npos)
                    {
                        m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&(m_FutureMarketDataHistoryQueue.at(i)),
                                             sizeof(m_FutureMarketDataHistoryQueue.at(i)));
                    }
                }
                FutureMarketDataCount++;
                usleep(2*1000);
                if(FutureMarketDataCount % 100 == 0)
                    break;
            }

            // Stock Market Data Replay
            for (int i = StockMarketDataCount; StockMarketDataCount < m_StockMarketDataHistoryQueue.size(); i++)
            {
                for (const Connection& connection : newConnections)
                {
                    std::string Messages = connection.Messages;
                    if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_STOCKMARKET) != std::string::npos)
                    {
                        m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&(m_StockMarketDataHistoryQueue.at(i)),
                                             sizeof(m_StockMarketDataHistoryQueue.at(i)));
                    }
                }
                StockMarketDataCount++;
                usleep(2*1000);
                if(StockMarketDataCount % 100 == 0)
                    break;
            }

            // Spot Market Data Replay
            for (int i = SpotMarketDataCount; SpotMarketDataCount < m_SpotMarketDataHistoryQueue.size(); i++)
            {
                for (const Connection& connection : newConnections)
                {
                    std::string Messages = connection.Messages;
                    if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_SPOTMARKET) != std::string::npos)
                    {
                        m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&(m_SpotMarketDataHistoryQueue.at(i)),
                                             sizeof(m_SpotMarketDataHistoryQueue.at(i)));
                    }
                }
                SpotMarketDataCount++;
                usleep(2*1000);
                if(SpotMarketDataCount % 100 == 0)
                    break;
            }

            // RiskReport Data Replay
            for (int i = RiskReportCount; RiskReportCount < m_RiskReportHistoryQueue.size(); i++)
            {
                for (const Connection& connection : newConnections)
                {
                    std::string Messages = connection.Messages;
                    if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_RISKREPORT) != std::string::npos)
                    {
                        m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&(m_RiskReportHistoryQueue.at(i)),
                                             sizeof(m_RiskReportHistoryQueue.at(i)));
                    }
                }
                RiskReportCount++;
                usleep(2*1000);
                if(RiskReportCount % 100 == 0)
                    break;
            }

            if((0 == FutureMarketDataCount % 1000 || 0 == StockMarketDataCount % 1000 || 0 == SpotMarketDataCount % 1000) && 
                (FutureMarketDataCount <= m_FutureMarketDataHistoryQueue.size() || StockMarketDataCount <= m_StockMarketDataHistoryQueue.size() 
                || SpotMarketDataCount <= m_SpotMarketDataHistoryQueue.size()))
            {
                FMTLOG(fmtlog::INF, "ServerEngine::HistoryDataReplay History Data Replay FutureMarketData:{} StockMarketData:{} "
                                    "SpotMarketData:{} EventgLog:{} OrderStatus:{} RiskReport:{}",
                        FutureMarketDataCount, StockMarketDataCount, SpotMarketDataCount, EventgLogCount, OrderStatusCount, RiskReportCount);
            }
            // History Data Replay done
            if(FutureMarketDataCount >= m_FutureMarketDataHistoryQueue.size() && EventgLogCount >= m_EventgLogHistoryQueue.size()
                    && StockMarketDataCount >= m_StockMarketDataHistoryQueue.size() && OrderStatusCount >= m_OrderStatusHistoryQueue.size()
                    && RiskReportCount >= m_RiskReportHistoryQueue.size() && SpotMarketDataCount >= m_SpotMarketDataHistoryQueue.size())
            {
                for (const Connection& connection : newConnections)
                {
                    std::string Messages = connection.Messages;
                    // Account Fund Data Replay
                    if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_ACCOUNTFUND) != std::string::npos)
                    {
                        for (auto it2 = m_LastAccountFundMap.begin(); it2 != m_LastAccountFundMap.end(); it2++)
                        {
                            m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&(it2->second), sizeof(it2->second));
                        }
                    }
                    // Account Position Data Replay
                    if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_ACCOUNTPOSITION) != std::string::npos)
                    {
                        
                        for (auto it2 = m_LastAccountPostionMap.begin(); it2 != m_LastAccountPostionMap.end(); it2++)
                        {
                            m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&(it2->second), sizeof(it2->second));
                        }
                    }
                    // // ColoStatus Data Replay
                    if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_COLOSTATUS) != std::string::npos)
                    {
                        
                        for (auto it2 = m_LastColoStatusMap.begin(); it2 != m_LastColoStatusMap.end(); it2++)
                        {
                            m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&(it2->second), sizeof(it2->second));
                        }
                    }
                    // // AppStatus Data Replay
                    if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_APPSTATUS) != std::string::npos)
                    {
                        
                        for (auto it2 = m_LastAppStatusMap.begin(); it2 != m_LastAppStatusMap.end(); it2++)
                        {
                            m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&(it2->second), sizeof(it2->second));
                        }
                    }
                }
                break;
            }
        }
        unsigned int end = Utils::getTimeMs();
        double elapsed = (end - start) / 1000.0;
        FMTLOG(fmtlog::INF, "ServerEngine::HistoryDataReplay History Data Replay End, connections:{}, Replay FutureMarketData:{} "
                            "StockMarketData:{} EventgLog:{} OrderStatus:{}, elapsed:{}s",
                m_HPPackServer->CountNewConnections(), FutureMarketDataCount, StockMarketDataCount, EventgLogCount, OrderStatusCount, elapsed);
        // clear
        m_HPPackServer->ClearNewConnections();
    }
}

void ServerEngine::LastHistoryDataReplay()
{
    const std::vector<Connection> newConnections = m_HPPackServer->SnapshotNewConnections();
    // EventLog Replay
    for (int i = 0; i < m_EventgLogHistoryQueue.size(); i++)
    {
        if(newConnections.empty())
            break;
        for (const Connection& connection : newConnections)
        {
            std::string Messages = connection.Messages;
            if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_EVENTLOG) != std::string::npos)
            {
                m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&(m_EventgLogHistoryQueue.at(i)), sizeof(m_EventgLogHistoryQueue.at(i)));
            }
        }
    }
    
    // AccountFund Replay
    for (auto it1 = m_LastAccountFundMap.begin(); it1 != m_LastAccountFundMap.end(); it1++)
    {
        if(newConnections.empty())
            break;
        for (const Connection& connection : newConnections)
        {
            std::string Messages = connection.Messages;
            if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_ACCOUNTFUND) != std::string::npos)
            {
                m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&(it1->second), sizeof(it1->second));
            }
        }
    }
    // AccountPosition Replay
    for (auto it1 = m_LastAccountPostionMap.begin(); it1 != m_LastAccountPostionMap.end(); it1++)
    {
        if(newConnections.empty())
            break;
        for (const Connection& connection : newConnections)
        {
            std::string Messages = connection.Messages;
            if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_ACCOUNTPOSITION) != std::string::npos)
            {
                m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&(it1->second), sizeof(it1->second));
            }
        }
    }
    // Market Data Replay
    for (const Connection& connection : newConnections)
    {
        std::string Messages = connection.Messages;
        if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_FUTUREMARKET) != std::string::npos)
        {
            for(auto it3 = m_LastFutureMarketDataMap.begin(); it3 != m_LastFutureMarketDataMap.end(); it3++)
            {
                m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&it3->second, sizeof(it3->second));
            }
        }

        if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_STOCKMARKET) != std::string::npos)
        {
            for(auto it3 = m_LastStockMarketDataMap.begin(); it3 != m_LastStockMarketDataMap.end(); it3++)
            {
                m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&it3->second, sizeof(it3->second));
            }
        }
    }
    // OrderStatus Replay
    for (auto it1 = m_OrderStatusHistoryQueue.begin(); it1 != m_OrderStatusHistoryQueue.end(); it1++)
    {
        if(newConnections.empty())
            break;
        for (const Connection& connection : newConnections)
        {
            std::string Messages = connection.Messages;
            if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_ORDERSTATUS) != std::string::npos)
            {
                m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&(*it1), sizeof(*it1));
            }
        }
    }
    // RiskReport
    for (auto it1 = m_LastTickerCancelRiskReportMap.begin(); it1 != m_LastTickerCancelRiskReportMap.end(); it1++)
    {
        if(newConnections.empty())
            break;
        for (const Connection& connection : newConnections)
        {
            std::string Messages = connection.Messages;
            if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_RISKREPORT) != std::string::npos)
            {
                m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&(it1->second), sizeof(it1->second));
            }
        }
    }
    for (auto it1 = m_LastLockedAccountRiskReportMap.begin(); it1 != m_LastLockedAccountRiskReportMap.end(); it1++)
    {
        if(newConnections.empty())
            break;
        for (const Connection& connection : newConnections)
        {
            std::string Messages = connection.Messages;
            if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_RISKREPORT) != std::string::npos)
            {
                m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&(it1->second), sizeof(it1->second));
            }
        }
    }
    for (auto it1 = m_LastRiskLimitRiskReportMap.begin(); it1 != m_LastRiskLimitRiskReportMap.end(); it1++)
    {
        if(newConnections.empty())
            break;
        for (const Connection& connection : newConnections)
        {
            std::string Messages = connection.Messages;
            if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_RISKREPORT) != std::string::npos)
            {
                m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&(it1->second), sizeof(it1->second));
            }
        }
    }

    for (auto it1 = m_LastRiskPositionLimitMap.begin(); it1 != m_LastRiskPositionLimitMap.end(); it1++)
    {
        if(newConnections.empty())
            break;
        for (const Connection& connection : newConnections)
        {
            std::string Messages = connection.Messages;
            if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_RISKREPORT) != std::string::npos)
            {
                m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&(it1->second), sizeof(it1->second));
            }
        }
    }

    // ColoStatus Replay
    for (auto it1 = m_LastColoStatusMap.begin(); it1 != m_LastColoStatusMap.end(); it1++)
    {
        if(newConnections.empty())
            break;
        for (const Connection& connection : newConnections)
        {
            std::string Messages = connection.Messages;
            if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_COLOSTATUS) != std::string::npos)
            {
                m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&(it1->second), sizeof(it1->second));
            }
        }
    }

    // AppStatus Replay
    for (auto it1 = m_LastAppStatusMap.begin(); it1 != m_LastAppStatusMap.end(); it1++)
    {
        if(newConnections.empty())
            break;
        for (const Connection& connection : newConnections)
        {
            std::string Messages = connection.Messages;
            if (Message::EClientType::EXMONITOR == connection.ClientType && Messages.find(MESSAGE_APPSTATUS) != std::string::npos)
            {
                m_HPPackServer->SendData(connection.dwConnID, (const unsigned char *)&(it1->second), sizeof(it1->second));
            }
        }
    }
    m_HPPackServer->ClearNewConnections();
}

void ServerEngine::UpdateUserPermissionTable(const Message::PackMessage &msg)
{
    std::string sql, op;
    Message::TLoginResponse rsp;
    FMTLOG(fmtlog::INF, "XRiskEngine::ParseUpdateUserPermissionCommand start size:{} {}", m_UserPermissionMap.size(), msg.Command.Command);
    if(ParseUpdateUserPermissionCommand(msg.Command.Command, sql, op, rsp))
    {
        std::string errorString;
        bool ok = m_UserDBManager->UpdateUserPermissionTable(sql, op, &ServerEngine::sqlite3_callback_UserPermission, errorString);
        if(ok)
        {
            if(Utils::equalWith(op, "INSERT"))
            {
                rsp.Operation = Message::EPermissionOperation::EUSER_ADD;
            }
            else if(Utils::equalWith(op, "UPDATE"))
            {
                rsp.Operation = Message::EPermissionOperation::EUSER_UPDATE;
            }
            else if(Utils::equalWith(op, "DELETE"))
            {
                rsp.Operation = Message::EPermissionOperation::EUSER_DELETE;
            }
            auto it = m_UserPermissionMap.find(rsp.Account);
            if(m_UserPermissionMap.end() == it)
            {
                m_UserPermissionMap.insert(std::pair<std::string, Message::TLoginResponse>(rsp.Account, rsp));
            }
            else
            {
                it->second.Operation = rsp.Operation;
            }
            QueryUserPermission();
            if(Message::EPermissionOperation::EUSER_DELETE == rsp.Operation)
            {
                m_UserPermissionMap.erase(rsp.Account);
            }
        }
        else
        {
            FMTLOG(fmtlog::WRN, "XRiskEngine::ParseUpdateUserPermissionCommand failed:{}", errorString);
        }
        FMTLOG(fmtlog::INF, "XRiskEngine::ParseUpdateUserPermissionCommand end size:{}", m_UserPermissionMap.size());
    }
}

bool ServerEngine::ParseUpdateUserPermissionCommand(const std::string& cmd, std::string& sql, std::string& op, Message::TLoginResponse& rsp)
{
    bool ret = true;
    sql.clear();
    std::vector<std::string> items;
    Utils::Split(cmd, ",", items);
    if(6 == items.size())
    {
        std::vector<std::string> keyValue;
        Utils::Split(items[0], ":", keyValue);
        std::string UserName = keyValue[1];
        strncpy(rsp.Account, UserName.c_str(), sizeof(rsp.Account));

        keyValue.clear();
        Utils::Split(items[1], ":", keyValue);
        std::string PassWord = keyValue[1];
        strncpy(rsp.PassWord, PassWord.c_str(), sizeof(rsp.PassWord));

        keyValue.clear();
        Utils::Split(items[2], ":", keyValue);
        std::string Operation = keyValue[1];

        keyValue.clear();
        Utils::Split(items[3], ":", keyValue);
        std::string Role = keyValue[1];
        strncpy(rsp.Role, Role.c_str(), sizeof(rsp.Role));

        keyValue.clear();
        Utils::Split(items[4], ":", keyValue);
        std::string Plugins = keyValue[1];
        strncpy(rsp.Plugins, Plugins.c_str(), sizeof(rsp.Plugins));

        keyValue.clear();
        Utils::Split(items[5], ":", keyValue);
        std::string Messages = keyValue[1];
        strncpy(rsp.Messages, Messages.c_str(), sizeof(rsp.Messages));

        std::string CurrentTime = Utils::getCurrentTimeUs();
        strncpy(rsp.UpdateTime, CurrentTime.c_str(), sizeof(rsp.UpdateTime));
        char buffer[1024] = {0};
        auto it = m_UserPermissionMap.find(UserName);
        if(m_UserPermissionMap.end() == it)
        {
            auto result = fmt::format_to_n(
                buffer, sizeof(buffer) - 1,
                "INSERT INTO UserPermissionTable(UserName,PassWord,Role,Plugins,Messages,UpdateTime) "
                "VALUES ('{}', '{}', '{}', '{}', '{}', '{}');",
                UserName, PassWord, Role, Plugins, Messages, CurrentTime);
            *result.out = '\0';
            op = "INSERT";
        }
        else
        {
            // Update
            if(Utils::equalWith(Operation, "Add") || Utils::equalWith(Operation, "Update"))
            {
                auto result = fmt::format_to_n(
                    buffer, sizeof(buffer) - 1,
                    "UPDATE UserPermissionTable SET PassWord='{}',Role='{}',Plugins='{}',Messages='{}',"
                    "UpdateTime='{}' WHERE UserName='{}';",
                    PassWord, Role, Plugins, Messages, CurrentTime, UserName);
                *result.out = '\0';
                op = "UPDATE";
            }
            else if(Utils::equalWith(Operation, "Delete"))
            {
                auto result = fmt::format_to_n(buffer, sizeof(buffer) - 1,
                                               "DELETE FROM UserPermissionTable WHERE UserName='{}';", UserName);
                *result.out = '\0';
                op = "DELETE";
            }
        }
        sql = buffer;
        FMTLOG(fmtlog::INF, "ServerEngine::ParseUpdateUserPermissionCommand successed, UserName:{} Role:{} Plugins:{} Messages:{} MapSize:{}",
                UserName, Role, Plugins, Messages, m_UserPermissionMap.size());
    }
    else
    {
        ret = false;
        auto result = fmt::format_to_n(rsp.ErrorMsg, sizeof(rsp.ErrorMsg) - 1, "invalid command: {}", cmd);
        *result.out = '\0';
        FMTLOG(fmtlog::WRN, "ServerEngine::ParseUpdateUserPermissionCommand invalid command, {}", cmd);
    }

    return ret;
}

int ServerEngine::sqlite3_callback_UserPermission(void *data, int argc, char **argv, char **azColName)
{
    for(int i = 0; i < argc; i++)
    {
        FMTLOG(fmtlog::INF, "ServerEngine::sqlite3_callback_UserPermission, {} {} = {}", (char*)data, azColName[i], argv[i]);
        std::string colName = azColName[i];
        std::string value = argv[i];
        static std::string UserName;
        static std::string PassWord;
        static std::string Role;
        static std::string Plugins;
        static std::string Messages;
        static std::string UpdateTime;

        if(Utils::equalWith(colName, "UserName"))
        {
            UserName = value;
        }
        if(Utils::equalWith(colName, "PassWord"))
        {
            PassWord = value.c_str();
        }
        if(Utils::equalWith(colName, "Role"))
        {
            Role = value.c_str();
        }
        if(Utils::equalWith(colName, "Plugins"))
        {
            Plugins = value.c_str();
        }
        if(Utils::equalWith(colName, "Messages"))
        {
            Messages = value.c_str();
        }
        if(Utils::equalWith(colName, "UpdateTime"))
        {
            std::string UpdateTime = value;
            Message::TLoginResponse& rsp = m_UserPermissionMap[UserName];
            strncpy(rsp.Account, UserName.c_str(), sizeof(rsp.Account));
            strncpy(rsp.PassWord, PassWord.c_str(), sizeof(rsp.PassWord));
            strncpy(rsp.Role, Role.c_str(), sizeof(rsp.Role));
            strncpy(rsp.Plugins, Plugins.c_str(), sizeof(rsp.Plugins));
            strncpy(rsp.Messages, Messages.c_str(), sizeof(rsp.Messages));
            rsp.Operation = Message::EPermissionOperation::EUSER_UPDATE;
            strncpy(rsp.UpdateTime, UpdateTime.c_str(), sizeof(rsp.UpdateTime));
        }
    }
    return 0;
}

bool ServerEngine::QueryUserPermission()
{
    std::string errorString;
    bool ret = m_UserDBManager->QueryUserPermission(&ServerEngine::sqlite3_callback_UserPermission, errorString);
    if(!ret)
    {
        FMTLOG(fmtlog::WRN, "ServerEngine::QueryUserPermission failed, {}", errorString);
    }
    else
    {
        m_HPPackServer->ForEachConnection([&](const Connection& connection) {
            if (Message::EClientType::EXMONITOR == connection.ClientType &&
                    (Utils::equalWith(connection.Account, "root") || Utils::equalWith(connection.Account, "admin")))
            {
                for (auto it2 = m_UserPermissionMap.begin(); it2 != m_UserPermissionMap.end(); it2++)
                {
                    Message::PackMessage message;
                    memset(&message, 0, sizeof(message));
                    message.MessageType = Message::EMessageType::ELoginResponse;
                    memcpy(&message.LoginResponse, &it2->second, sizeof(message.LoginResponse));
                    m_HPPackServer->SendData(connection.dwConnID,
                                         (const unsigned char *)&message, sizeof(message));
                }
            }
        });
    }
    return ret;
}

void ServerEngine::UpdateAppStatusTable()
{
    static bool ok = false;
    if(!ok && m_CurrentTimeStamp / 1000 == m_AppStatusStoreTime / 1000)
    {
        FMTLOG(fmtlog::INF, "ServerEngine::UpdateAppStatusTable, App:{}", m_AppStatusMap.size());
        std::string errorString;
        m_UserDBManager->UpdateAppStatusTable("DELETE FROM AppStatusTable;", "DELETE", &ServerEngine::sqlite3_callback_AppStatus, errorString);
        for(auto it = m_AppStatusMap.begin(); it != m_AppStatusMap.end(); it++)
        {
            std::string Status = it->second.Status;
            // 收盘后进程状态为NoStart的进程App不进行存储
            if(Status != "NoStart")
            {
                char sql[256] = {0};
                auto result = fmt::format_to_n(
                    sql, sizeof(sql) - 1,
                    "INSERT INTO AppStatusTable(Colo, AppName, Account, PID, Status, UpdateTime) "
                    "VALUES ('{}', '{}', '{}', '{}', '{}', '{}');",
                    it->second.Colo, it->second.AppName, it->second.Account, it->second.PID,
                    it->second.Status, Utils::getCurrentTimeUs());
                *result.out = '\0';
                m_UserDBManager->UpdateAppStatusTable(sql, "INSERT", &ServerEngine::sqlite3_callback_AppStatus, errorString);
            }
        }
        ok = true;
    }
}

int ServerEngine::sqlite3_callback_AppStatus(void *data, int argc, char **argv, char **azColName)
{
    for(int i = 0; i < argc; i++)
    {
        FMTLOG(fmtlog::INF, "ServerEngine::sqlite3_callback_AppStatus, {} {} = {}", (char*)data, azColName[i], argv[i]);
        std::string colName = azColName[i];
        std::string value = argv[i];
        static std::string Colo;
        static std::string AppName;
        static std::string Account;
        static std::string PID;
        static std::string Status;

        if(Utils::equalWith(colName, "Colo"))
        {
            Colo = value;
        }
        if(Utils::equalWith(colName, "AppName"))
        {
            AppName = value;
        }
        if(Utils::equalWith(colName, "Account"))
        {
            Account = value;
        }
        if(Utils::equalWith(colName, "PID"))
        {
            PID = value;
        }
        if(Utils::equalWith(colName, "Status"))
        {
            Status = value;
            std::string Key = Colo + ":" + AppName + ":" + Account;
            Message::TAppStatus& AppStatus = m_AppStatusMap[Key];
            strncpy(AppStatus.Colo, Colo.c_str(), sizeof(AppStatus.Account));
            strncpy(AppStatus.AppName, AppName.c_str(), sizeof(AppStatus.AppName));
            strncpy(AppStatus.Account, Account.c_str(), sizeof(AppStatus.Account));
            AppStatus.PID = atoi(PID.c_str());
            strncpy(AppStatus.Status, "NoStart", sizeof(AppStatus.Status));
        }
    }
    return 0;
}

void ServerEngine::CheckAppStatus()
{
    static bool ok = false;
    if(!ok && m_CurrentTimeStamp/1000 == m_AppCheckTime/1000)
    {
        FMTLOG(fmtlog::INF, "ServerEngine::CheckAppStatus, App:{}", m_AppStatusMap.size());
        for(auto it = m_AppStatusMap.begin(); it != m_AppStatusMap.end(); it++)
        {
            if(Utils::equalWith(it->second.Status, "NoStart"))
            {
                char errorString[256] = {0};
                auto result = fmt::format_to_n(
                    errorString, sizeof(errorString) - 1,
                    "Colo: {} AppName: {} Account: {} NoStart",
                    it->second.Colo, it->second.AppName, it->second.Account);
                *result.out = '\0';
                Message::PackMessage message;
                memset(&message, 0, sizeof(message));
                message.MessageType = Message::EMessageType::EEventLog;
                message.EventLog.Level = Message::EEventLogLevel::EWARNING;
                strncpy(message.EventLog.Colo, it->second.Colo, sizeof(message.EventLog.Colo));
                strncpy(message.EventLog.App, it->second.AppName, sizeof(message.EventLog.App));
                strncpy(message.EventLog.Account, it->second.Account, sizeof(message.EventLog.Account));
                strncpy(message.EventLog.Event, errorString, sizeof(message.EventLog.Event));
                strncpy(message.EventLog.UpdateTime, Utils::getCurrentTimeUs(), sizeof(message.EventLog.UpdateTime));
                HandleEventLog(message);
                FMTLOG(fmtlog::WRN, "Colo: {} AppName: {} Account: {} NoStart", it->second.Colo, it->second.AppName, it->second.Account);
            }
        }
        ok = true;
    }
}

bool ServerEngine::IsTrading()const
{
    return m_Trading;
}

void ServerEngine::CheckTrading()
{
    std::string buffer = Utils::getCurrentTimeMs() + 11;
    m_CurrentTimeStamp = Utils::getTimeStampMs(buffer.c_str());
    m_Trading  = (m_CurrentTimeStamp >= m_OpenTime && m_CurrentTimeStamp <= m_CloseTime);
}
