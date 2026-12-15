LogRegFunctions = {
    forward = function(self, sparce_vector)
        local weighted_sum = 0
        for k, v in pairs(sparce_vector) do
            weighted_sum = weighted_sum + v * self.coef[k]
        end
        return 1 / (1 +  math.exp(-weighted_sum))
    end,

    backward = function(self, sparce_vector, target)
        local p = self:forward(sparce_vector)
        self.loss = self.loss - math.log(target and p or (1 - p))
        local loss_grad = target and -1/p or 1/(1 - p)
        local dl_dweighted_sum = loss_grad *  p * (1 - p)
        for k, v in pairs(sparce_vector) do
            self.sparce_grad[k] = self.sparce_grad[k] + dl_dweighted_sum * v
        end
    end,
}

function MakeSparceVectorByTerms(terms, indexes, values)
    local sparce_vector = {}
    for _, term in ipairs(terms) do
        local ind = indexes[term]
        if ind then sparce_vector[ind] = values[ind] end
    end
    return sparce_vector
end

function GetL2Norm(sparce_vector)
    local l2norm = 0
    for _, value in pairs(sparce_vector) do
        l2norm = l2norm + math.pow(value, 2)
    end
    return math.sqrt(l2norm)
end

function L2Normalize(sparce_vector)
    local l2norm = GetL2Norm(sparce_vector)
    l2norm = l2norm == 0 and 1 or l2norm
    for k, v in pairs(sparce_vector) do
        sparce_vector[k] = v / l2norm
    end
    return sparce_vector
end

function CreateLogRegModel(coef)
    return setmetatable({
        coef = coef,
        loss = 0,
        sparce_grad = setmetatable({}, {__index = function() return 0 end})
    }, {__index = LogRegFunctions})
end

function SaltStr(str)
    return md5 and md5.hash and md5.hash(str .. "+salt_str") or str
end

function CreateLogRegPipeline(config)
    return {
        version = config.version,
        min_num_worked_terms = config.min_num_worked_terms,
        num_train_iter = 0,
        num_spam = 0,
        model = CreateLogRegModel(config.coef),
        vectorize = function(terms)
            local vector = L2Normalize(MakeSparceVectorByTerms(terms, config.indexes, config.idf))
            vector[0] = 1 
            return vector
        end,
        worked_terms = function()
            local terms = Context.GetMD5OfWorkedTermsByCategory and Context:GetMD5OfWorkedTermsByCategory(config.category) or ""
            local salted_terms = {}
            for term in terms:gmatch("%S+") do
                table.insert(salted_terms, SaltStr(term))
            end
            return salted_terms
        end,
        predict = function(self)
            local worked_terms = self.worked_terms()
            return #worked_terms > self.min_num_worked_terms and self.model:forward(self.vectorize(worked_terms)) or 0
        end,
        update = function(self, target)
            local worked_terms = self.worked_terms()
            if #worked_terms > self.min_num_worked_terms then
                self.num_train_iter = self.num_train_iter + 1
                self.num_spam = target and self.num_spam + 1 or self.num_spam
                self.model:backward(self.vectorize(worked_terms), target)
            end
        end,
    }
end

function SpamWordsIdfLogRegPrediction()
    return CreateLogRegPipeline(LogRegSpamInferenceConfig):predict()
end

function PhishingTermsIdfLogRegPrediction()
    return CreateLogRegPipeline(LogRegPhishingInferenceConfig):predict()
end

function SpamWordsIdfLogRegTrainPrediction()
    return LogRegSpamTrainPipeline:predict()
end

function SpamWordsIdfLogRegUpdateGradients(target)
    LogRegSpamTrainPipeline:update(target)
end

function SpamWordsLogRegTrainState()
    local p = LogRegSpamTrainPipeline
    return {
        version = p.version,
        num_train_iter = p.num_train_iter,
        num_spam = p.num_spam,
        loss = p.model.loss,
        sparce_grad = p.model.sparce_grad,
    }
end
