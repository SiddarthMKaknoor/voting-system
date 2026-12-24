import "dotenv/config";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import morgan from "morgan";
import rateLimit from "express-rate-limit";
import mongoose from "mongoose";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { randomBytes } from "crypto";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";

const app = express();
const serverDirectory = path.dirname(fileURLToPath(import.meta.url));
const clientBuildDirectory = path.resolve(serverDirectory, "../../client/dist");
const hasClientBuild = existsSync(clientBuildDirectory);
const allowedOrigins = (process.env.CLIENT_ORIGIN || "http://localhost:5173")
  .split(",")
  .map(origin => origin.trim())
  .filter(Boolean);
app.set("trust proxy", 1);
app.use(helmet());
app.use(cors({ origin: allowedOrigins }));
app.use(express.json({ limit: "1mb" }));
app.use(morgan("dev"));
app.use("/api/auth", rateLimit({ windowMs: 15 * 60 * 1000, limit: 80 }));
const { Schema, model } = mongoose;

const User = model("User", new Schema({
  name: { type:String, required:true, trim:true }, email:{type:String,required:true,unique:true,lowercase:true},
  mobile:String, organizationSlug:{type:String,required:true}, passwordHash:{type:String,required:true},
  role:{type:String,enum:["voter","election_admin","system_admin"],default:"voter"}
},{timestamps:true}));
const Organization = model("Organization", new Schema({
  name:{type:String,required:true}, slug:{type:String,required:true,unique:true}, active:{type:Boolean,default:true}
},{timestamps:true}));
const Candidate = model("Candidate", new Schema({
  election:{type:Schema.Types.ObjectId,ref:"Election",required:true,index:true},
  name:{type:String,required:true}, position:{type:String,required:true}, symbol:{type:String,required:true},
  department:String, className:String, photoUrl:String, biography:String, manifesto:String
},{timestamps:true}));
const Election = model("Election", new Schema({
  title:{type:String,required:true}, organization:{type:String,required:true}, description:String,
  organizationSlug:{type:String,lowercase:true,trim:true,index:true},
  startAt:{type:Date,required:true}, endAt:{type:Date,required:true},
  positions:[String], status:{type:String,enum:["draft","scheduled","active","completed"],default:"draft"},
  resultsPublished:{type:Boolean,default:false}, createdBy:{type:Schema.Types.ObjectId,ref:"User"}
},{timestamps:true}));
const Vote = model("Vote", new Schema({
  election:{type:Schema.Types.ObjectId,ref:"Election",required:true,index:true},
  voter:{type:Schema.Types.ObjectId,ref:"User",required:true,index:true},
  selections:[{position:String,candidate:{type:Schema.Types.ObjectId,ref:"Candidate"}}],
  receiptHash:{type:String,required:true}
},{timestamps:true}));
Vote.schema.index({ election:1, voter:1 }, { unique:true });
const Activity = model("Activity", new Schema({
  actor:{type:Schema.Types.ObjectId,ref:"User"}, organizationSlug:String, action:String, target:String, detail:String
},{timestamps:true}));

const asyncRoute = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);
const tokenFor = user => jwt.sign({ id:user._id }, process.env.JWT_SECRET, { expiresIn:"8h" });
const auth = asyncRoute(async (req,res,next) => {
  const h=req.headers.authorization||"";
  if(!h.startsWith("Bearer ")) return res.status(401).json({message:"Please sign in."});
  let payload;
  try { payload=jwt.verify(h.slice(7),process.env.JWT_SECRET); }
  catch { return res.status(401).json({message:"Session expired. Please sign in again."}); }
  const user=await User.findById(payload.id).select("role organizationSlug");
  if(!user) return res.status(401).json({message:"Please sign in."});
  req.user={id:String(user._id),role:user.role,organizationSlug:user.organizationSlug};
  next();
});
const allow = (...roles) => (req,res,next) => roles.includes(req.user.role) ? next() : res.status(403).json({message:"You do not have permission to do this."});
const log = (actor,action,target,detail="",organizationSlug) => Activity.create({actor,organizationSlug,action,target,detail});
const canAccessElection = async (election,user) => {
  if(user.role==="system_admin") return true;
  let organizationSlug=election.organizationSlug;
  if(!organizationSlug) {
    const value=String(election.organization||"").trim();
    const organization=await Organization.findOne({$or:[{slug:value.toLowerCase()},{name:value}]}).select("slug");
    organizationSlug=organization?.slug;
  }
  return Boolean(organizationSlug&&organizationSlug===user.organizationSlug);
};
const electionAccess = asyncRoute(async(req,res,next)=>{
  const election=await Election.findById(req.params.id);
  if(!election) return res.status(404).json({message:"Election not found"});
  if(!await canAccessElection(election,req.user)) return res.status(403).json({message:"This election belongs to another organization."});
  req.election=election;
  next();
});

app.get("/api/health",(req,res)=>{
  const databaseReady=mongoose.connection.readyState===1;
  res.status(databaseReady?200:503).json({status:databaseReady?"ok":"unavailable",service:"VOTEX API",database:databaseReady?"connected":"disconnected"});
});
app.post("/api/auth/register",asyncRoute(async(req,res)=>{
  const data=z.object({
    name:z.string().trim().min(2),
    email:z.string().trim().email().transform(value=>value.toLowerCase()),
    mobile:z.string().optional(),
    organizationSlug:z.string().trim().toLowerCase().min(2),
    password:z.string().min(8)
  }).parse(req.body);
  const exists=await User.findOne({email:data.email});
  if(exists) return res.status(409).json({message:"An account with this email already exists."});
  const org=await Organization.findOne({slug:data.organizationSlug,active:true});
  if(!org) return res.status(400).json({message:"Organization membership slug is not recognized. Ask your organization administrator."});
  const user=await User.create({...data,passwordHash:await bcrypt.hash(data.password,12)});
  await log(user._id,"USER_REGISTERED",user.email,"",user.organizationSlug);
  res.status(201).json({token:tokenFor(user),user:{id:user._id,name:user.name,email:user.email,role:user.role}});
}));
app.post("/api/auth/login",asyncRoute(async(req,res)=>{
  const {email,password}=z.object({
    email:z.string().trim().email().transform(value=>value.toLowerCase()),
    password:z.string().min(1)
  }).parse(req.body);
  const user=await User.findOne({email});
  if(!user||!(await bcrypt.compare(password,user.passwordHash))) return res.status(401).json({message:"Invalid email or password."});
  await log(user._id,"USER_LOGIN",user.email,"",user.organizationSlug);
  res.json({token:tokenFor(user),user:{id:user._id,name:user.name,email:user.email,role:user.role}});
}));
app.get("/api/auth/me",auth,asyncRoute(async(req,res)=>{
  const u=await User.findById(req.user.id).select("-passwordHash");
  if(!u) return res.status(404).json({message:"User not found"});
  res.json({user:{id:u._id,name:u.name,email:u.email,role:u.role,organizationSlug:u.organizationSlug}});
}));
app.get("/api/organizations",asyncRoute(async(req,res)=>res.json(await Organization.find({active:true}).select("name slug"))));

app.get("/api/elections",auth,asyncRoute(async(req,res)=>{
  const filter=req.user.role==="system_admin"?{}:{organizationSlug:req.user.organizationSlug};
  const rows=await Election.find(filter).sort({startAt:-1});
  const voted=await Vote.find({voter:req.user.id}).select("election");
  const ids=new Set(voted.map(v=>String(v.election)));
  res.json(rows.map(e=>({...e.toObject(),hasVoted:ids.has(String(e._id))})));
}));
app.get("/api/elections/:id",auth,electionAccess,asyncRoute(async(req,res)=>{
  const e=req.election;
  const candidates=await Candidate.find({election:e._id});
  const hasVoted=!!await Vote.exists({election:e._id,voter:req.user.id});
  res.json({election:e,candidates,hasVoted});
}));
app.post("/api/elections",auth,allow("election_admin","system_admin"),asyncRoute(async(req,res)=>{
  const d=z.object({
    title:z.string().trim().min(3),
    organization:z.string().trim().min(2),
    description:z.string().optional(),
    startAt:z.string().min(1),
    endAt:z.string().min(1),
    positions:z.array(z.string().trim().min(1)).default([]).refine(values=>new Set(values).size===values.length,"Positions must be unique."),
    status:z.enum(["draft","scheduled","active"]).default("draft")
  }).parse(req.body);
  const startAt=new Date(d.startAt);
  const endAt=new Date(d.endAt);
  if(Number.isNaN(startAt.getTime())||Number.isNaN(endAt.getTime())) return res.status(400).json({message:"Please provide valid election dates."});
  if(endAt<=startAt) return res.status(400).json({message:"End date must be after start date."});
  const organization=await Organization.findOne({
    active:true,
    $or:[{slug:d.organization.toLowerCase()},{name:d.organization}]
  });
  if(!organization) return res.status(400).json({message:"Choose an active organization name or membership slug."});
  if(req.user.role!=="system_admin"&&organization.slug!==req.user.organizationSlug) return res.status(403).json({message:"You can only create elections for your organization."});
  const e=await Election.create({...d,organization:organization.name,organizationSlug:organization.slug,startAt,endAt,createdBy:req.user.id});
  await log(req.user.id,"ELECTION_CREATED",e._id,e.title,organization.slug); res.status(201).json(e);
}));
app.patch("/api/elections/:id",auth,allow("election_admin","system_admin"),electionAccess,asyncRoute(async(req,res)=>{
  const updates=z.object({
    title:z.string().trim().min(3),
    description:z.string(),
    startAt:z.string().min(1),
    endAt:z.string().min(1),
    positions:z.array(z.string().trim().min(1)).refine(values=>new Set(values).size===values.length,"Positions must be unique."),
    status:z.enum(["draft","scheduled","active","completed"])
  }).partial().strict().refine(value=>Object.keys(value).length>0,"At least one field is required.").parse(req.body);
  const startAt=updates.startAt?new Date(updates.startAt):req.election.startAt;
  const endAt=updates.endAt?new Date(updates.endAt):req.election.endAt;
  if(Number.isNaN(startAt.getTime())||Number.isNaN(endAt.getTime())) return res.status(400).json({message:"Please provide valid election dates."});
  if(endAt<=startAt) return res.status(400).json({message:"End date must be after start date."});
  const e=await Election.findByIdAndUpdate(req.params.id,{$set:{...updates,startAt,endAt}},{new:true,runValidators:true});
  await log(req.user.id,"ELECTION_UPDATED",e._id,e.title,req.user.organizationSlug); res.json(e);
}));
app.post("/api/elections/:id/candidates",auth,allow("election_admin","system_admin"),electionAccess,asyncRoute(async(req,res)=>{
  const e=req.election;
  const d=z.object({name:z.string().trim().min(2),position:z.string().trim().min(2),symbol:z.string().trim().min(1),department:z.string().optional(),className:z.string().optional(),photoUrl:z.string().url().optional().or(z.literal("")),biography:z.string().optional(),manifesto:z.string().optional()}).parse(req.body);
  if(e.positions.length&&!e.positions.includes(d.position)) return res.status(400).json({message:"Candidate position must match one of the election positions."});
  const c=await Candidate.create({...d,election:e._id}); await log(req.user.id,"CANDIDATE_ADDED",c._id,c.name,e.organizationSlug); res.status(201).json(c);
}));
app.post("/api/votes/:electionId",auth,allow("voter"),asyncRoute(async(req,res)=>{
  const e=await Election.findById(req.params.electionId);
  if(!e) return res.status(404).json({message:"Election not found"});
  if(!await canAccessElection(e,req.user)) return res.status(403).json({message:"You can only vote in elections for your organization."});
  const now=new Date();
  if(e.status!=="active"||now<e.startAt||now>e.endAt) return res.status(400).json({message:"This election is not currently open."});
  const selections=z.array(z.object({
    position:z.string().trim().min(1),
    candidate:z.string().regex(/^[a-f\d]{24}$/i)
  })).min(1).parse(req.body?.selections);
  const candidateIds=selections.map(s=>s.candidate);
  const valid=await Candidate.find({_id:{$in:candidateIds},election:e._id});
  if(valid.length!==candidateIds.length) return res.status(400).json({message:"One or more candidate selections are invalid."});
  const candidatesById=new Map(valid.map(candidate=>[String(candidate._id),candidate]));
  if(selections.some(selection=>candidatesById.get(selection.candidate)?.position!==selection.position)) {
    return res.status(400).json({message:"Each candidate must match the selected position."});
  }
  const allowedPositions=new Set(e.positions.length?e.positions:valid.map(c=>c.position));
  if(selections.some(s=>!allowedPositions.has(s.position))) return res.status(400).json({message:"Invalid position selected."});
  if(new Set(selections.map(s=>s.position)).size!==selections.length) return res.status(400).json({message:"Choose only one candidate per position."});
  if(selections.length!==allowedPositions.size) return res.status(400).json({message:"Choose one candidate for every election position."});
  const receipt=randomBytes(12).toString("hex").toUpperCase();
  const receiptHash=await bcrypt.hash(receipt,10);
  // Unique compound index is the final server-side guard against double voting.
  try {
    await Vote.create({election:e._id,voter:req.user.id,selections:selections.map(s=>({position:s.position,candidate:s.candidate})),receiptHash});
  } catch(err) {
    if(err.code===11000) return res.status(409).json({message:"A vote has already been submitted for this election."});
    throw err;
  }
  await log(req.user.id,"VOTE_SUBMITTED",e._id,"Ballot stored; selections are not included in activity logs.",e.organizationSlug);
  res.status(201).json({message:"Your vote has been recorded.",receipt});
}));
app.get("/api/elections/:id/results",auth,electionAccess,asyncRoute(async(req,res)=>{
  const e=req.election;
  if(!e.resultsPublished && !["election_admin","system_admin"].includes(req.user.role)) return res.status(403).json({message:"Results have not been published."});
  const totals=await Vote.aggregate([{$match:{election:e._id}},{$unwind:"$selections"},{$group:{_id:{candidate:"$selections.candidate",position:"$selections.position"},votes:{$sum:1}}}]);
  const candidates=await Candidate.find({election:e._id});
  const results=candidates.map(c=>({candidateId:c._id,name:c.name,position:c.position,symbol:c.symbol,votes:totals.find(t=>String(t._id.candidate)===String(c._id))?.votes||0}));
  res.json({election:e,totalVotes:await Vote.countDocuments({election:e._id}),results});
}));
app.patch("/api/elections/:id/publish-results",auth,allow("election_admin","system_admin"),electionAccess,asyncRoute(async(req,res)=>{
  const e=await Election.findByIdAndUpdate(req.params.id,{resultsPublished:true,status:"completed"},{new:true});
  await log(req.user.id,"RESULTS_PUBLISHED",e._id,e.title,e.organizationSlug); res.json(e);
}));
app.get("/api/admin/overview",auth,allow("election_admin","system_admin"),asyncRoute(async(req,res)=>{
  if(req.user.role!=="system_admin") {
    const electionIds=await Election.find({organizationSlug:req.user.organizationSlug}).distinct("_id");
    const [users,elections,active,votes,candidates]=await Promise.all([
      User.countDocuments({organizationSlug:req.user.organizationSlug}),
      Election.countDocuments({organizationSlug:req.user.organizationSlug}),
      Election.countDocuments({organizationSlug:req.user.organizationSlug,status:"active"}),
      Vote.countDocuments({election:{$in:electionIds}}),
      Candidate.countDocuments({election:{$in:electionIds}})
    ]);
    return res.json({users,elections,active,organizations:1,votes,candidates});
  }
  const [users,elections,active,orgs,votes,candidates]=await Promise.all([
    User.countDocuments(),Election.countDocuments(),Election.countDocuments({status:"active"}),Organization.countDocuments(),Vote.countDocuments(),Candidate.countDocuments()
  ]);
  res.json({users,elections,active,organizations:orgs,votes,candidates});
}));
app.get("/api/admin/users",auth,allow("system_admin"),asyncRoute(async(req,res)=>res.json(await User.find().select("-passwordHash").sort({createdAt:-1}).limit(300))));
app.patch("/api/admin/users/:id/role",auth,allow("system_admin"),asyncRoute(async(req,res)=>{
  const role=z.enum(["voter","election_admin","system_admin"]).parse(req.body?.role);
  const u=await User.findByIdAndUpdate(req.params.id,{role},{new:true}).select("-passwordHash");
  if(!u) return res.status(404).json({message:"User not found"});
  await log(req.user.id,"USER_ROLE_CHANGED",u._id,role,u.organizationSlug); res.json(u);
}));
app.get("/api/admin/activity",auth,allow("system_admin","election_admin"),asyncRoute(async(req,res)=>{
  const filter=req.user.role==="system_admin"?{}:{organizationSlug:req.user.organizationSlug};
  res.json(await Activity.find(filter).sort({createdAt:-1}).limit(100).populate("actor","name email"));
}));
app.post("/api/admin/organizations",auth,allow("system_admin"),asyncRoute(async(req,res)=>{
  const d=z.object({name:z.string().trim().min(2),slug:z.string().trim().toLowerCase().min(2).regex(/^[a-z0-9-]+$/)}).parse(req.body);
  const o=await Organization.create(d); res.status(201).json(o);
}));

app.use((err,req,res,next)=>{
  if(err instanceof z.ZodError) return res.status(400).json({message:"Please check the submitted fields.",errors:err.issues});
  if(err instanceof mongoose.Error.CastError||err instanceof mongoose.Error.ValidationError) return res.status(400).json({message:"The submitted data is invalid."});
  if(err?.code===11000) return res.status(409).json({message:"A record with this value already exists."});
  if(err instanceof SyntaxError&&err.status===400&&"body" in err) return res.status(400).json({message:"Request body must contain valid JSON."});
  console.error(err); res.status(500).json({message:"Something went wrong. Please try again."});
});
app.use("/api",(req,res)=>res.status(404).json({message:"API route not found."}));
if(hasClientBuild) app.use(express.static(clientBuildDirectory));
app.get("*",(req,res)=>{
  if(!hasClientBuild) return res.status(404).json({message:"Frontend build is not available. Run the client build before serving the website."});
  res.sendFile(path.join(clientBuildDirectory,"index.html"));
});

async function migrateLegacyElectionOrganizations() {
  const elections=await Election.find({$or:[{organizationSlug:{$exists:false}},{organizationSlug:null}]}).select("_id organization").lean();
  if(!elections.length) return;
  const organizations=await Organization.find().select("name slug").lean();
  const organizationsByName=new Map();
  for(const organization of organizations) {
    organizationsByName.set(organization.slug.toLowerCase(),organization);
    organizationsByName.set(organization.name.trim().toLowerCase(),organization);
  }
  const operations=elections.flatMap(election=>{
    const organization=organizationsByName.get(String(election.organization||"").trim().toLowerCase());
    return organization?[{updateOne:{filter:{_id:election._id},update:{$set:{organizationSlug:organization.slug}}}}]:[];
  });
  if(operations.length) await Election.bulkWrite(operations);
  if(operations.length<elections.length) {
    console.warn(`${elections.length-operations.length} existing election(s) could not be matched to an organization; only system administrators can manage them.`);
  }
}

async function start() {
  if(!process.env.MONGO_URI) throw new Error("MONGO_URI is required. Configure a reachable MongoDB connection string.");
  if(!process.env.JWT_SECRET||process.env.JWT_SECRET.length<32) throw new Error("JWT_SECRET must contain at least 32 characters.");
  const port=Number(process.env.PORT||4000);
  if(!Number.isInteger(port)||port<1||port>65535) throw new Error("PORT must be a valid TCP port.");
  try {
    await mongoose.connect(process.env.MONGO_URI);
  } catch(error) {
    console.error("MongoDB connection failed. Check MONGO_URI and the database network access settings.",error.name);
    throw new Error("MongoDB connection failed.");
  }
  mongoose.connection.on("disconnected",()=>console.error("MongoDB connection was lost; reconnecting."));
  mongoose.connection.on("error",error=>console.error("MongoDB connection error.",error.name));
  await Vote.init();
  await migrateLegacyElectionOrganizations();
  const server=await new Promise((resolve,reject)=>{
    const instance=app.listen(port,"0.0.0.0",()=>resolve(instance));
    instance.once("error",reject);
  });
  console.log(`VOTEX API listening on 0.0.0.0:${port}`);
  for(const signal of ["SIGTERM","SIGINT"]) {
    process.once(signal,()=>{
      server.close(()=>{
        mongoose.disconnect().catch(error=>console.error("MongoDB shutdown failed.",error.name));
      });
    });
  }
}

start().catch(error=>{
  const configurationError=[
    "MONGO_URI is required. Configure a reachable MongoDB connection string.",
    "JWT_SECRET must contain at least 32 characters.",
    "PORT must be a valid TCP port."
  ].find(message=>message===error.message);
  console.error("VOTEX API startup failed.",configurationError||error.code||error.name);
  process.exitCode=1;
});
