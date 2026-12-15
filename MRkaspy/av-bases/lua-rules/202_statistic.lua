local CStatisticSender = {}
CStatisticSender.__index = CStatisticSender

function CStatisticSender.Create()
    local ret = {}
    ret.Doc = nil
    setmetatable(ret, CStatisticSender)
    return ret
end

function CStatisticSender:PushFields(stats)
    if self.Doc ~= nil then
        self.Doc:Join(stats)
    else
        self.Doc = stats
    end
end

function CloudSetNotifyStringWrapper(statString)
    Context:CloudSetNotifyString("DocStat", statString)
end

function CStatisticSender:DoSend(statString)
    CloudSetNotifyStringWrapper(statString)
end

function CStatisticSender:Send()
    if self.Doc == nil then
        return
    end
    local docStat = self.Doc:Construct()
    if use_ksn_notify then
        self:DoSend(docStat)
    end
    if type(Context.SaveDocumentStatistics) == 'function' then
        Context:SaveDocumentStatistics(docStat)
    end

    self.Doc = nil
end

local StatisticSenderInstance = nil

function GetStatistic()
    return StatisticSenderInstance
end

function CreateStatistic()
    -- temporary hack - no need set global, it should be callback
    StatisticSenderInstance = CStatisticSender.Create()
    return StatisticSenderInstance
end

function CreateStatisticWriter()
    -- strategy. Adhere to CBsonWriter interface in case switching to another document model.
    return CBsonWriter.Create()
end
