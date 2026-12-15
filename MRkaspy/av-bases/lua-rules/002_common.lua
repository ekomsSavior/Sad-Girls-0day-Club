function Equal(a1,a2)
    return a1 == a2
end

function Functor1Equal(a1,a2)
    return a1() == a2
end

function Return(a)
    return a
end

function BindLess(f1,f2)
  return function()
    return f1() < f2()
  end
end

function BindNot(func)
  return function (...)
    return not func(...)
  end
end

function BindOr(f1,f2)
  return function ()
    return f1() or f2()
  end
end

function BindAnd(f1,f2)
  return function ()
    return f1() and f2()
  end
end

function Bind1(func, arg1)
  return function (...)
    return func(arg1, ...)
  end
end

function Bind2(func, arg1, arg2)
  return function (...)
    return func(arg1, arg2, ...)
  end
end

function Bind3(func, arg1, arg2, arg3)
  return function (...)
    return func(arg1, arg2, arg3, ...)
  end
end

function EmptyTable(tab)
    for k,v in pairs(tab) do
        tab[k]=nil
    end
end

function IsTableEmpty(t)
    for _, _ in pairs(t) do
        return false
    end
    return true
end

Table = {}

function Table.Size(t)
    local size = 0
    for _ in pairs(t) do size = size + 1 end
    return size
end    

function Table.Transform(t,trnsfm)
    local ret = {}
    for _,v in pairs(t) do
        local rec = trnsfm(v)
        if rec then
            table.insert(ret, rec)
        end
    end
    return ret
end

function Table.CrossJoin(t1,t2,cmp,slct)
    local ret = {}
    for _,v1 in pairs(t1) do
        for _,v2 in pairs(t2) do
            if cmp(v1,v2) then
                table.insert(ret, slct(v1,v2))
            end
        end
    end
    return ret
end

function Table.Slice(array, from, to)
    assert(from <= to)

    local last = to
    if last > #array then
        last = #array
    end

    local res = {}
    for i = from, last do
        table.insert(res, array[i])
    end
    return res
end

function Table.Unique(t)
    local ret = {}
    local set = {}
    for _,v in pairs(t) do
        if not set[v] then
            set[v] = 1
            table.insert(ret, v)
        end
    end    
    return ret
end

-- first t1 elements, then t2 
function Table.UnionAll(t1,t2)
    local ret = {}
 
    for k,v in ipairs(t1) do
       table.insert(ret, v)
    end

    for k,v in ipairs(t2) do
       table.insert(ret, v)
    end
 
    return ret
end

function Table.FindByValue(tbl, elem, op)
    op = op or function(a,b) return a == b end
    for _, curr in ipairs(tbl) do
        if op(curr, elem) then
            return curr
        end
    end

    return nil
end

function Table.DeleteIf(tbl, ifFnctr)
    local ret = {}

    for _, curr in ipairs(tbl) do
        if not ifFnctr(curr) then
            table.insert(ret, curr)
        end
    end

    return ret
end

function Table.ForEach(tbl, ifFnctr)
    for _, curr in ipairs(tbl) do
        ifFnctr(curr)
    end
end

function Table.ShallowCopy(t)
    local ret = {}
    for k,v in pairs(t) do
        ret[k] = v
    end
    return ret
end

function Table.DeepCopy(orig)
    local orig_type = type(orig)
    local copy
    if orig_type == 'table' then
        copy = {}
        for orig_key, orig_value in next, orig, nil do
            copy[Table.DeepCopy(orig_key)] = Table.DeepCopy(orig_value)
        end
        setmetatable(copy, Table.DeepCopy(getmetatable(orig)))
    else
        copy = orig
    end
    return copy
end

function Table.CountIf(tbl, ifFnctr)
    local count = 0
    for key, _ in pairs(tbl) do
        if ifFnctr(key) then
            count = count + 1
        end
    end
    return count
end

function Table.SumIf(tbl, ifFnctr)
    local sum = 0
    for key, value in pairs(tbl) do
        if tonumber(value) and ifFnctr(key) then
            sum = sum + tonumber(value)
        end
    end
    return sum
end

BitOperation = {}

function BitOperation.Xor(a,b)
    local p,c = 1,0
    while a > 0 and b > 0 do
        local ra,rb = a%2,b%2
        if ra ~= rb then 
            c = c + p
        end
        a,b,p = (a-ra)/2, (b-rb)/2, p*2
    end
    if a < b then 
        a = b
    end
    while a > 0 do
        local ra = a%2
        if ra > 0 then 
            c = c + p
        end
        a,p = (a-ra)/2, p*2
    end
    return c
end

function BitOperation.Shift(num, bits_count, right)
    if right then
        return math.floor(num / (2 ^ bits_count))
    else
        return num * (2 ^ bits_count) % (2 ^ 32)
    end
end

function CaseInsensitiveCompare(lhs, rhs)
    lhs = lhs and lhs:lower() or nil
    rhs = rhs and rhs:lower() or nil
    return lhs == rhs
end

function CompatToString(v)
    local tointeger = math.tointeger
    if tointeger then
        local i = tointeger(v)
        if i == v then v = i end
    end
    return tostring(v)
end

function TruncateStringTable(strings, separator, max_length)
    local result = {}
    local length = 0 - #separator
    for _, str in ipairs(strings) do
        length = length + #str + #separator
        if length > max_length then break end
        table.insert(result, str)
    end
    return result
end
