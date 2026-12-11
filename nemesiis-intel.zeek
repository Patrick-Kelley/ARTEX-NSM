@load policy/frameworks/intel/seen

redef Intel::read_files += { fmt("%s/nemesiis.intel", @DIR), fmt("%s/huntress-nemesiis.intel", @DIR),
                          fmt("%s/acronis-nemesiis.intel", @DIR) };
