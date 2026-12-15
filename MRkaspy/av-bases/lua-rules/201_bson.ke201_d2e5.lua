local tostring = CompatToString

local EscapeChars = setmetatable({
    ["\n"] = "\\n",
    ["\r"] = "\\r",
    ["\t"] = "\\t",
    ["\b"] = "\\b",
    ["\f"] = "\\f",
    ['"' ] = '\\"',
    ["\\"] = "\\\\",
}, {__index = function(t, k) return string.format("\\u%04x", k:byte()) end})

function EscapeJsonCharecters(data)
    local result = data:gsub('[%z\1-\31\\"]', EscapeChars)
    result = result:gsub("\xE2\x80\xA8", "\\u2028")
    result = result:gsub("\xE2\x80\xA9", "\\u2029")
    return result
end

CBsonWriter = {}
CBsonWriter.__index = CBsonWriter

function CBsonWriter.Create()
    local ret = {}
    ret.content = {}
    setmetatable(ret, CBsonWriter)
    return ret
end

function CBsonWriter:put(str)
    table.insert(self.content, str or nil)
    return self
end

function CBsonWriter:put_all(t)
    assert(self.content ~= t, "attempt to copy writer to itself")
    for _,v in ipairs(t) do self:put(v) end
    return self
end

function CBsonWriter:put_key(name)
    assert(type(name) == "string", "key name must be string")
    return self:put(#self.content > 0 and ','):put('"'):put(name):put('":')
end

function CBsonWriter:PushStr(name, value)
    return self:put_key(name):put('"'):put(EscapeJsonCharecters(tostring(value))):put('"')
end

function CBsonWriter:PushInt(name, value)
    return self:put_key(name):put(tostring(value))
end

function CBsonWriter:PushDocumentsArray(name, docs)
    self:put_key(name):put('[')
    local separator
    for _,docn in ipairs(docs) do
        self:put(separator):put('{'):put_all(docn.content):put('}')
        separator = ','
    end
    return self:put(']')
end

function CBsonWriter:Join(anotherWriter)
    self:put(#self.content > 0 and #anotherWriter.content > 0 and ',')
    return self:put_all(anotherWriter.content)
end

function CBsonWriter:Construct()
    table.insert(self.content, 1, '{')
    table.insert(self.content, '}')
    local ret = table.concat(self.content)
    self.content = {}
    return ret
end
