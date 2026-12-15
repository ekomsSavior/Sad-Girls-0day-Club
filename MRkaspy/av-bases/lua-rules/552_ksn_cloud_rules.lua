KsnCloudRules = {Services = {}}
setmetatable(KsnCloudRules, {__index = Table.DeepCopy(AdvancedRulesBase)})

function KsnCloudRules:DoGetRules(statisticWriter)
    if not use_cloud or not IsCloudVerdict() or GetCloudTransportType() ~= 'ksn' then 
        Context:Logger(KAS_LOG_LEVEL.INFO, "[KsnCloudRules] not use_cloud")
        return {}
    end

    local rules = {}
    rules = Table.UnionAll(rules, self.CheckAnswerRules)

    local serializer = nil
    if IsPermittedReputationUser() then
        local uriSblIps = {}
        local smtpDomain = ''
        local domainIpsStats = {}
        serializer = ReputationSerializerInterface.Create()
        serializer:ScheduleCheck(uriSblIps, smtpDomain)

        if serializer:HaveRequestData() then
            serializer:SetRequestString()
            SetReputationStrategy(self)
            rules = Table.UnionAll(rules, ReputationRules)
        end
    end

    local contexts = {}
    for k, v in pairs(self.Services) do
        if type(v.Enabled) ~= "function" or v:Enabled() then
            local context = {request = type(v.GetRequest) == "function" and v:GetRequest()}
            if context.request then
                local req = JSON:encode(context.request)
                Context:Logger(KAS_LOG_LEVEL.INFO, "[KsnCloudRules] " .. k .. " request = " .. req)
                Context:CloudSetRequestString(k, req)
                contexts[k] = context
            end
            local rule = type(v.GetRules) == "function" and v:GetRules(context)
            if rule then rules = Table.UnionAll(rules, rule) end
        end
    end

    if #rules == 0 then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[KsnCloudRules] nothing to send ")
        return {}
    end

    if Context:SendToCloud(GeneralParameters.CloudTimeLimit) ~= 0 then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[KsnCloudRules] something wrong with cloud :) ")
        return {}
    end

    for k, v in pairs(contexts) do
        local res = Context:CloudGetAnswerString(k)
        if res then
            Context:Logger(KAS_LOG_LEVEL.INFO, "[KsnCloudRules] " .. k .. " response = " .. res)
            v.response = JSON:decode(res)
        end
    end

    local reputationAnswer = Context:CloudGetAnswerString("reputation")
    if reputationAnswer and serializer then
        local lists = serializer:GetMatchedLists(reputationAnswer)
        Context:Logger(KAS_LOG_LEVEL.DEBUG, 'Reputation answer : ' .. reputationAnswer)
        for _,v in pairs(lists) do
            Context:Logger(KAS_LOG_LEVEL.DEBUG, 'Reputation : ' .. v.hash .. ' type = ' .. v.data .. ' result = ' .. v.code)
        end
        SetReputationListsHeader(lists)
        self:SetContext("reputation_lists", MatchLists(lists, statisticWriter))
        self:SetContext("raw_reputation_lists", MatchListsRaw(lists))
    end

    return rules
end

function KsnCloudRules:GetRules()
    self:ResetContext()
    
    local statisticWriter = CreateStatisticWriter()

    local rules = self:DoGetRules(statisticWriter)

    GetStatistic():PushFields(statisticWriter)

    return rules
end

function KsnCloudRules:GetName()
    return "cloud"
end

function KsnCloudRules:GetWorkflow()
    return StopOnWeightLimitReached
end

KsnCloudRules.CheckAnswerRules = {
    {
        Id="Cloud",
        Conditions=
        {
            {TextSize, max=UDS_TEXT_SIZE_LIMIT},
            {CloudCheckAnswer1},
        },
        Actions=
        {
            {DoSetSpamRate},
        },
    },
}
