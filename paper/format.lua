-- Pandoc Lua Filter for Clean VS Code Markdown -> Dual IEEE HTML & Native IEEEtran LaTeX
-- Ensures paper.md stays 100% pure CommonMark/GFM (zero Pandoc ::: divs or [@cite] tags)
-- while exporting:
--   1. Standalone two-column IEEE HTML (output/paper.html)
--   2. Idiomatic IEEEtran LaTeX (paper.tex, output/paper.tex, overleaf_submission/main.tex)
--      with native \cite{...}, \bibliographystyle{IEEEtran}, \bibliography{references},
--      \begin{figure*}[!t], and \begin{table*}[!t].

local num_to_bibkey = {
  [1]  = "yaacoub2020security",
  [2]  = "javaid2012cyber",
  [3]  = "meier2015mavlink",
  [4]  = "koubaa2019micro",
  [5]  = "mavlink_serialization",
  [6]  = "mavlink_signing",
  [7]  = "nist_fips180_4",
  [8]  = "rfc2104",
  [9]  = "rfc9420_mls",
  [10] = "rfc9750_mls_arch",
  [11] = "dietz2023swarm",
  [12] = "espressif_espnow",
  [13] = "nist_fips203",
  [14] = "nist_fips204",
  [15] = "hashimoto2025cosmos",
  [16] = "halderman2009lest",
  [17] = "espressif_esp32_trm",
  [18] = "bernstein2008chacha",
  [19] = "bernstein2005poly1305",
  [20] = "rfc8439",
  [21] = "daemen2002design",
  [22] = "nist_fips197",
  [23] = "mcgrew2004gcm",
  [24] = "nist_sp800_38d",
  [25] = "bernstein2012ed25519",
  [26] = "rfc8032",
  [27] = "bernstein2006curve25519",
  [28] = "rfc7748",
  [29] = "rfc5869",
  [30] = "chow2002white",
  [31] = "ishai2003private",
  [32] = "allouch2019securing",
  [33] = "ieee8021ae_macsec",
  [34] = "macenski2022robot",
  [35] = "weidner2021dcgka",
  [36] = "alwen2022cocoa",
  [37] = "alwen2023freek",
  [38] = "kohbrok2025dmls",
  [39] = "wallez2023treesync",
  [40] = "chevalier2024quarantined",
  [41] = "hale2025apq",
  [42] = "soler2026mls",
  [43] = "rochford2026uas",
  [44] = "xue2026hide",
  [45] = "schwabe2020kemtls",
  [46] = "espressif_pqc",
  [47] = "blanco2026pqc",
  [48] = "dolevyau1983security",
  [49] = "bos2016differential",
  [50] = "rfc6479",
  [51] = "espressif_memory",
  [52] = "rivest1998chaffing",
  [53] = "espressif_rng",
  [54] = "joux2006authentication",
  [55] = "bernstein2005cache",
  [56] = "grover1996fast",
  [57] = "zelenka2025beekem",
  [58] = "shapiro2011crdt",
  [59] = "lamport1978time",
  [60] = "rfc9180_hpke",
}

local unnumbered_titles = {
  ["data and code availability"] = true,
  ["acknowledgment"] = true,
  ["author contributions and conflicts of interest"] = true,
  ["references"] = true,
}

local function stringify_trim(el)
  local s = pandoc.utils.stringify(el)
  return s:gsub("^%s+", ""):gsub("%s+$", "")
end

-- Convert IEEE numeric citations in LaTeX text (e.g. "{[}1{]}, {[}2{]}" or "{[}10{]}--{[}12{]}") to \cite{k1,k2}
local function convert_numeric_cites_in_tex(tex)
  -- Unescape Pandoc's {[}d+{]} back to [d+] for numeric citations
  tex = tex:gsub("{%[}(%d+){%]}", "[%1]")

  -- 1. Expand ranges like [10]--[12] or [10]–[12] into [10], [11], [12]
  tex = tex:gsub("%[(%d+)%]%-%-?%[(%d+)%]", function(a_str, b_str)
    local a, b = tonumber(a_str), tonumber(b_str)
    if a and b and a <= b and b <= 65 and (b - a) <= 15 then
      local parts = {}
      for k = a, b do
        table.insert(parts, "[" .. tostring(k) .. "]")
      end
      return table.concat(parts, ", ")
    end
    return "[" .. a_str .. "]--[" .. b_str .. "]"
  end)
  tex = tex:gsub("%[(%d+)%]–%[(%d+)%]", function(a_str, b_str)
    local a, b = tonumber(a_str), tonumber(b_str)
    if a and b and a <= b and b <= 65 and (b - a) <= 15 then
      local parts = {}
      for k = a, b do
        table.insert(parts, "[" .. tostring(k) .. "]")
      end
      return table.concat(parts, ", ")
    end
    return "[" .. a_str .. "]--[" .. b_str .. "]"
  end)

  -- 2. Collapse consecutive "[n1], [n2], ..." sequences into \cite{key1,key2,...}
  local pos = 1
  local out = {}
  local len = #tex
  while pos <= len do
    local s, e, first_num = tex:find("%[(%d+)%]", pos)
    if not s then
      table.insert(out, tex:sub(pos))
      break
    end
    local n1 = tonumber(first_num)
    if n1 and num_to_bibkey[n1] then
      table.insert(out, tex:sub(pos, s - 1))
      local keys = { num_to_bibkey[n1] }
      local cur_end = e
      while true do
        local ns, ne, next_num = tex:find("^,%s*%[(%d+)%]", cur_end + 1)
        if ns then
          local nk = tonumber(next_num)
          if nk and num_to_bibkey[nk] then
            table.insert(keys, num_to_bibkey[nk])
            cur_end = ne
          else
            break
          end
        else
          break
        end
      end
      table.insert(out, "\\cite{" .. table.concat(keys, ",") .. "}")
      pos = cur_end + 1
    else
      table.insert(out, tex:sub(pos, e))
      pos = e + 1
    end
  end
  return table.concat(out)
end

local function blocks_to_clean_latex(blks)
  local tex = pandoc.write(pandoc.Pandoc(blks), "latex")
  tex = tex:gsub("^%s+", ""):gsub("%s+$", "")
  tex = tex:gsub("\\texttt{NEED\\_INFO}", "\\needinfo{}")
  tex = tex:gsub("NEED\\_INFO", "\\needinfo{}")
  tex = convert_numeric_cites_in_tex(tex)
  return tex
end

local function render_latex_table(tbl, caption_override, table_idx)
  local aligns = {}
  for i, spec in ipairs(tbl.colspecs) do
    local al = tostring(spec[1])
    if al:match("AlignRight") then
      aligns[i] = "r"
    elseif al:match("AlignCenter") then
      aligns[i] = "c"
    else
      aligns[i] = "l"
    end
  end

  local lines = {}
  table.insert(lines, "\\begin{table*}[!t]")
  table.insert(lines, "\\centering")
  if caption_override and caption_override ~= "" then
    table.insert(lines, "\\caption{" .. caption_override .. "}")
  end
  table.insert(lines, "\\label{tab:t" .. tostring(table_idx) .. "}")
  table.insert(lines, "\\footnotesize")
  table.insert(lines, "\\resizebox{\\textwidth}{!}{%")
  table.insert(lines, "\\begin{tabular}{@{}" .. table.concat(aligns, "") .. "@{}}")
  table.insert(lines, "\\toprule")

  if tbl.head and tbl.head.rows then
    for _, row in ipairs(tbl.head.rows) do
      local cells = {}
      for _, cell in ipairs(row.cells) do
        local cell_tex = blocks_to_clean_latex(cell.contents):gsub("%s+", " ")
        table.insert(cells, "\\textbf{" .. cell_tex .. "}")
      end
      table.insert(lines, table.concat(cells, " & ") .. " \\\\")
    end
    if #tbl.head.rows > 0 then
      table.insert(lines, "\\midrule")
    end
  end

  for _, body in ipairs(tbl.bodies) do
    for _, row in ipairs(body.body) do
      local cells = {}
      for _, cell in ipairs(row.cells) do
        local cell_tex = blocks_to_clean_latex(cell.contents):gsub("%s+", " ")
        table.insert(cells, cell_tex)
      end
      table.insert(lines, table.concat(cells, " & ") .. " \\\\")
    end
  end

  table.insert(lines, "\\bottomrule")
  table.insert(lines, "\\end{tabular}%")
  table.insert(lines, "}")
  table.insert(lines, "\\end{table*}")
  return pandoc.RawBlock("latex", table.concat(lines, "\n"))
end

local function extract_single_image(block)
  if block.t == "Para" and #block.content == 1 and block.content[1].t == "Image" then
    return block.content[1]
  end
  return nil
end

local function is_metadata_table(tbl)
  if tbl.head and tbl.head.rows and #tbl.head.rows > 0 then
    local row = tbl.head.rows[1]
    if row.cells and #row.cells > 0 then
      local first_cell = stringify_trim(row.cells[1].contents)
      if first_cell:find("IEEE Manuscript Metadata") then
        return true
      end
    end
  end
  return false
end

function Code(el)
  if el.text:find("NEED_INFO") and FORMAT:match("html") then
    local html = el.text:gsub("NEED_INFO", '<span class="need-info">NEED_INFO</span>')
    return pandoc.RawInline("html", "<code>" .. html .. "</code>")
  end
  return nil
end

function Str(el)
  if el.text:find("NEED_INFO") and FORMAT:match("html") then
    local html = el.text:gsub("NEED_INFO", '<span class="need-info">NEED_INFO</span>')
    return pandoc.RawInline("html", html)
  end
  return nil
end

function Pandoc(doc)
  local is_latex = FORMAT:match("latex") ~= nil
  local blocks = pandoc.List()
  local title_seen = false
  local in_abstract = false
  local in_references = false
  local pending_table_caption = nil
  local table_idx = 0

  local i = 1
  local n = #doc.blocks
  while i <= n do
    local block = doc.blocks[i]

    -- 1. Capture Manuscript Title from first H1
    if block.t == "Header" and block.level == 1 and not title_seen then
      doc.meta.title = pandoc.MetaInlines(block.content)
      title_seen = true

    -- 2. Skip HorizontalRule separators in IEEEtran LaTeX
    elseif is_latex and block.t == "HorizontalRule" then
      -- omit Markdown horizontal rules in IEEEtran LaTeX

    -- 3. Handle top IEEE Manuscript Metadata table
    elseif block.t == "Table" and is_metadata_table(block) then
      if not is_latex then
        blocks:insert(pandoc.Div({ block }, pandoc.Attr("", { "ieee-frontmatter" })))
      end

    -- 4. Handle Section Headers
    elseif block.t == "Header" then
      local heading_text = stringify_trim(block.content)
      local lower_text = heading_text:lower()

      if lower_text == "references" and is_latex then
        in_references = true
        in_abstract = false
      elseif lower_text == "abstract" then
        in_abstract = true
        in_references = false
        if not is_latex then
          block.level = 1
          block.classes:insert("unnumbered")
          blocks:insert(block)
        end
      else
        in_abstract = false
        in_references = false
        if block.level > 1 then
          block.level = block.level - 1
        end

        if is_latex then
          if unnumbered_titles[lower_text] then
            local sec_tex = "\\section*{" .. heading_text .. "}"
            blocks:insert(pandoc.RawBlock("latex", sec_tex))
          else
            if #block.content >= 2 and block.content[1].t == "Str" and block.content[2].t == "Space" then
              local first_tok = block.content[1].text
              if (block.level == 1 and first_tok:match("^[IVX]+%.$"))
                or (block.level == 2 and first_tok:match("^[A-Z]%.$"))
                or (block.level == 3 and first_tok:match("^%d+%)$")) then
                block.content:remove(1)
                block.content:remove(1)
              end
            end
            local clean_title = blocks_to_clean_latex({ pandoc.Plain(block.content) })
            local cmd = "section"
            if block.level == 2 then cmd = "subsection"
            elseif block.level >= 3 then cmd = "subsubsection" end
            blocks:insert(pandoc.RawBlock("latex", "\\" .. cmd .. "{" .. clean_title .. "}"))
          end
        else
          blocks:insert(block)
        end
      end

    -- 5. Skip manual Markdown reference entries in LaTeX (handled by \bibliography{references})
    elseif is_latex and in_references then
      -- omit manual Markdown reference paragraphs in LaTeX

    -- 6. Extract Abstract & Index Terms in LaTeX mode
    elseif is_latex and in_abstract and block.t == "Para" then
      local para_str = stringify_trim(block)
      if para_str:match("^Index Terms[—%-:]") then
        local kw = para_str:gsub("^Index Terms%s*[—%-:]+%s*", ""):gsub("%.$", "")
        doc.meta.keywords_line = pandoc.MetaInlines({ pandoc.RawInline("latex", kw) })
        in_abstract = false
      else
        local abs_tex = blocks_to_clean_latex({ block })
        doc.meta.abstract = pandoc.MetaBlocks({ pandoc.RawBlock("latex", abs_tex) })
      end

    elseif is_latex and block.t == "Para" and stringify_trim(block):match("^Index Terms[—%-:]") then
      local para_str = stringify_trim(block)
      local kw = para_str:gsub("^Index Terms%s*[—%-:]+%s*", ""):gsub("%.$", "")
      doc.meta.keywords_line = pandoc.MetaInlines({ pandoc.RawInline("latex", kw) })
      in_abstract = false

    -- 7. Convert Image + "*Fig. X. ...*" Caption into IEEEtran \begin{figure*}[!t] in LaTeX
    elseif is_latex and extract_single_image(block) ~= nil then
      local img = extract_single_image(block)
      local src_pdf = img.src:gsub("%.svg$", ".pdf")
      local stem = img.src:match("([^/]+)%.%w+$") or "fig"
      local cap_tex = ""
      if i + 1 <= n and doc.blocks[i + 1].t == "Para" then
        local next_str = stringify_trim(doc.blocks[i + 1])
        if next_str:match("^Fig%.%s*%d+%.") then
          -- Unwrap outer Emph if italicized in Markdown
          local next_blk = doc.blocks[i + 1]
          local inlines = next_blk.content
          if #inlines == 1 and inlines[1].t == "Emph" then
            inlines = inlines[1].content
          end
          cap_tex = blocks_to_clean_latex({ pandoc.Plain(inlines) })
          cap_tex = cap_tex:gsub("^Fig%.%s*%d+%.%s*", "")
          i = i + 1
        end
      end
      if cap_tex == "" then
        cap_tex = blocks_to_clean_latex({ pandoc.Plain(img.caption) })
      end
      local fig_lines = {
        "\\begin{figure*}[!t]",
        "\\centering",
        "\\includegraphics[width=0.94\\textwidth]{" .. src_pdf .. "}",
        "\\caption{" .. cap_tex .. "}",
        "\\label{fig:" .. stem .. "}",
        "\\end{figure*}",
      }
      blocks:insert(pandoc.RawBlock("latex", table.concat(fig_lines, "\n")))

    -- 8. Detect IEEE "**TABLE I. ...**" caption paragraphs preceding a Table in LaTeX
    elseif is_latex and block.t == "Para" and stringify_trim(block):match("^TABLE [IVX]+[%.%s—:]") then
      local inlines = block.content
      if #inlines == 1 and inlines[1].t == "Strong" then
        inlines = inlines[1].content
      end
      local cap_tex = blocks_to_clean_latex({ pandoc.Plain(inlines) })
      cap_tex = cap_tex:gsub("^TABLE [IVX]+[%.%s—:]+", "")
      pending_table_caption = cap_tex

    -- 9. Convert Tables to IEEEtran table* in LaTeX mode
    elseif is_latex and block.t == "Table" then
      table_idx = table_idx + 1
      blocks:insert(render_latex_table(block, pending_table_caption, table_idx))
      pending_table_caption = nil

    -- 10. Convert ordinary paragraphs/lists in LaTeX mode with native \cite{...} & \needinfo{}
    elseif is_latex then
      if pending_table_caption ~= nil then
        blocks:insert(pandoc.RawBlock("latex", pending_table_caption))
        pending_table_caption = nil
      end
      local blk_tex = blocks_to_clean_latex({ block })
      blocks:insert(pandoc.RawBlock("latex", blk_tex))

    else
      blocks:insert(block)
    end

    i = i + 1
  end

  doc.blocks = blocks
  return doc
end
