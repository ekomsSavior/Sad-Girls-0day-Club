-- transform table by applying f to each element of table
function map(container, f)
	local res = {}
  for k,v in pairs(container) do 
		res[k] = f(v)
	end
	return res
end

-- filter table, according to predicate f
function filter(container, f)
	local res = {}
	for k,v in pairs(container) do
		if (f(v)) then 
			table.insert(res, v) 
		end
	end
	return res
end

-- apply function with side effects for each element of table
function forEach(container, f)
	for k,v in pairs(container) do 
		f(v) 
	end
end

-- creates negation of function with one argument
function not1(f)
	local function cl(a)
		return not f(a)
	end
	return cl
end

function isNil(a)
	return not a
end

function getIterator(array)
	local i = 1
	local function iterator()
		local result = array and array[i] or nil
		if result then
			i = i + 1
		end
		return result
	end
	local function reset()
		i = 1
	end
	local function count()
		return #array
	end
	return iterator, reset, count
end

function slice(array, from, to)
	local res = {}
	local to = to < (#array + 1) and to or (#array + 1)
	if (from < to) then
		for i = from, to do
			table.insert(res, array[i])
		end
	end
	return res
end

function toslice(array, to)
	return slice(array, 1, to)
end

function fromslice(array, from)
	return slice(array, from, #array + 1)
end

function memoize(f)
	local cache = cache
	function cl()
		if not cache then
			cache = f()
		end
		return cache
	end
	return cl
end
