local TimeoutProcessor = {}
TimeoutProcessor.__index = TimeoutProcessor

function TimeoutProcessor.Create(methodsInfos)
    local ret = {}
    setmetatable(ret, TimeoutProcessor)

    ret.Inaccuracy = 0
    ret.MethodsInfos = {}
    for _, info in ipairs(methodsInfos) do
        ret:Add(info.Name, info.GetCheckTimeLimit, info.SequentialTimeoutsLimit, info.TemporarySleepLimit, info.Description)  
    end
    return ret
end

function TimeoutProcessor:Add(name, timeLimitGetter, sequentialTimeoutsLimit, temporarySleepLimit, description)
    table.insert(self.MethodsInfos, 
        { Name = name, 
          LastCheckTime = 0, 
          GetCheckTimeLimit = timeLimitGetter, 
          SequentialTimeouts = 0, 
          SequentialTimeoutsLimit = sequentialTimeoutsLimit, 
          TemporarySleepStartTime = 0, 
          TemporarySleepLimit = temporarySleepLimit, 
          Description = description, })
end

function TimeoutProcessor:SetInaccuracy(inaccuracy)
    self.Inaccuracy = inaccuracy
end

function TimeoutProcessor:GetMethodInfo(method)
    for _, method_timestamp in ipairs(self.MethodsInfos) do
        if method == method_timestamp.Name then
            return method_timestamp
        end
    end

    return nil
end

function TimeoutProcessor:IsTemporaryDisabled(method)
    local info = self:GetMethodInfo(method)
    if info == nil then
        return false
    end

    if info.TemporarySleepStartTime == 0 then
        return false
    end

    local seconds,_ = GetCurrentTime()
    if seconds < (info.TemporarySleepStartTime + info.TemporarySleepLimit) then
        Context:Logger(KAS_LOG_LEVEL.INFO, '[TimeoutProcessor] : ' .. info.Description .. ' method group are still temporary disabled.')
        return true
    end

    -- wake up
    Context:Logger(KAS_LOG_LEVEL.WARNING, '[TimeoutProcessor] : ' .. info.Description .. ' method group are started.')
    info.TemporarySleepStartTime = 0
    info.SequentialTimeouts = 0
    return false
end

function TimeoutProcessor:ProcessSpentTime(method, timestamp)
    local info = self:GetMethodInfo(method)
    if info == nil then
        return
    end

    -- GetCurrentTime sometimes is behind physical time provided by drivers
    -- we must round it up to next processor quantum 
    info.LastCheckTime = timestamp + self.Inaccuracy

    -- it seems that technology didnt work 
    -- time less than margin of error caused by cpp/lua marshalling
    -- just skip
    if timestamp < self.Inaccuracy then
        Context:Logger(KAS_LOG_LEVEL.INFO, '[TimeoutProcessor] : ' .. info.Description .. ' method group worked less then inaccuracy.')
        return
    end

    local threshold = info.GetCheckTimeLimit()
    if threshold > 2000 then
        threshold = threshold / 2
    end

    if info.LastCheckTime < threshold then
        Context:Logger(KAS_LOG_LEVEL.INFO, '[TimeoutProcessor] : ' .. info.Description .. ' method group has completed in time.')
        info.SequentialTimeouts = 0
    else
        Context:Logger(KAS_LOG_LEVEL.INFO, '[TimeoutProcessor] : ' .. info.Description .. ' method group timeout exceeded.')
        info.SequentialTimeouts = info.SequentialTimeouts + 1
    end

    if info.SequentialTimeouts >= info.SequentialTimeoutsLimit then
        -- get some sleep
        info.TemporarySleepStartTime,_ = GetCurrentTime()
        Context:Logger(KAS_LOG_LEVEL.WARNING, '[TimeoutProcessor] : ' .. info.Description .. ' method group are temporary disabled. Wake up after ' .. tostring(info.TemporarySleepLimit) .. ' seconds.')
    end
end

function TimeoutProcessor:GetRemainingTime(method)
    local info = self:GetMethodInfo(method)
    if info == nil then
        return 0
    end

    local spentTime = info.LastCheckTime
    Context:Logger(KAS_LOG_LEVEL.INFO, '[TimeoutProcessor] : ' .. info.Description .. ' method group has consume '  .. tostring(spentTime) .. ' ms.')
    local userTimeout = info.GetCheckTimeLimit()
    Context:Logger(KAS_LOG_LEVEL.INFO, '[TimeoutProcessor] : ' .. info.Description .. ' method group user timeout '  .. tostring(userTimeout) .. ' ms.')

    if spentTime >= userTimeout then
        return 0
    end

    return userTimeout - spentTime
end

function GetDnsTimeout() 
    local timeout = tonumber(Context:GetAttribute(attrs.MAIL_ATTR_CONFIG_DNS_TIMEOUT))
    if timeout == 0 then
        return 10*1000 -- copy paste from engine
    else
        return timeout
    end
end

MethodsTimestampsInfo = {
    {   Name = DNS_based_rules,
        SequentialTimeoutsLimit = 5, -- after sequent timeouts limit - technology will sleep 
        TemporarySleepLimit = 5 * 60, -- seconds
        GetCheckTimeLimit = GetDnsTimeout,
        Description = 'DNS based heuristics', },
}

function GetTimeoutProcessor()
    if TimeoutProcessorInstance == nil then
        TimeoutProcessorInstance = TimeoutProcessor.Create(MethodsTimestampsInfo)
        -- This parameter is used during aritmetic operations with time
        -- Margin of error
        local inaccuracy = 15
        TimeoutProcessorInstance:SetInaccuracy(inaccuracy)
    end
    return TimeoutProcessorInstance
end
