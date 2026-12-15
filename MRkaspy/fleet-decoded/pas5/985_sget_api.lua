-- DomainPair table:
-- string raw_domain
-- string norm_domain
-- c-tor Create
-- m-tor Normalize

DomainPair = {}
DomainPair.__index = DomainPair

function DomainPair:Normalize()
    -- Just copy raw to norm yet
    self.norm_domain = self.raw_domain
end

function DomainPair.Create(raw_val)
    local ret = {}
    setmetatable(ret,DomainPair)

    ret.raw_domain = raw_val
    ret:Normalize()

    return ret
end

function GetDomainListForSGet()
    local ret = {}
    for _,domain in pairs(GetDomainForResolve()) do
        table.insert(ret,DomainPair.Create(domain))
    end
    return ret
end


