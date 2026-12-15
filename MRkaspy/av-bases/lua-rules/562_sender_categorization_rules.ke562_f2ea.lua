-- Prepare data for fast search
local SenderCategoriesAndDomains = {}

for category, domains in pairs(SenderCategoriesAndDomainsList) do
    for _, domain in ipairs(domains) do
        local domain = domain:lower()
        local item = SenderCategoriesAndDomains[domain]
        if not item then
            SenderCategoriesAndDomains[domain] = { category }
        else
            table.insert(item, category)
        end
    end
end

SenderCategoriesAndDomainsList = nil -- free original list
-- Prepare end


function AddSenderCategoryHeader(categoryName)
    DoSetInfo({info="Sender-Category: " .. categoryName})
end

local function AssignSenderCategories(from_domain)
    local categories = SenderCategoriesAndDomains[from_domain]
    
    if not categories then
        return false
    end
    
    for _, category in ipairs(categories) do
        if category ~= "" then
            AddSenderCategoryHeader(category)
        end
    end
    return true
end

function DoAssignSenderCategories()
    local from_domain = GetFromDomain():lower()
    local found = AssignSenderCategories(from_domain)
    
    if not found then
        local success, org_domain = pcall(ParseOrganizationDomain, from_domain)
        
        if success and org_domain and org_domain ~= from_domain then
            AssignSenderCategories(org_domain)
        end
    end
    
    if BodySize({max=1000000}) and CategoryMatch({category="Content/Massmail/Updates"}) then
        AddSenderCategoryHeader("Updates")
    end
end


SenderCategorization_rules = {
    {
        Id = "sender_categorize_message",
        
        Conditions = {}, -- all messages need to be categorized
        
        Actions =
        {
            {DoAssignSenderCategories},
        },
    },
}
