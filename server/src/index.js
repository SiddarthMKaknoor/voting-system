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
import { z } from "zod";

const app = express();
app.use(helmet());
app.use(cors({ origin: process.env.CLIENT_ORIGIN || "http://localhost:5173" }));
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
  actor:{type:Schema.Types.ObjectId,ref:"User"}, action:String, target:String, detail:String
},{timestamps:true}));

const asyncRoute = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);
const tokenFor = user => jwt.sign({ id:user._id, role:user.role }, process.env.JWT_SECRET, { expiresIn:"8h" });
const auth = asyncRoute(async (req,res,next) => {
  const h=req.headers.authorization||"";
  if(!h.startsWith("Bearer ")) return res.status(401).json({message:"Please sign in."});
  try { req.user=jwt.verify(h.slice(7),process.env.JWT_SECRET); next(); }
  catch { return res.status(401).json({message:"Session expired. Please sign in again."}); }
});
const allow = (...roles) => (req,res,next) => roles.includes(req.user.role) ? next() : res.status(403).json({message:"You do not have permission to do this."});
const log = (actor,action,target,detail="") => Activity.create({actor,action,target,detail});

app.get("/api/health",(req,res)=>res.json({status:"ok",service:"VOTEX API"}));
app.post("/api/auth/register",asyncRoute(async(req,res)=>{
  const data=z.object({name:z.string().min(2),email:z.string().email(),mobile:z.string().optional(),organizationSlug:z.string().min(2),password:z.string().min(8)}).parse(req.body);
  const exists=await User.findOne({email:data.email.toLowerCase()});
  if(exists) return res.status(409).json({message:"An account with this email already exists."});
  const org=await Organization.findOne({slug:data.organizationSlug,active:true});
  if(!org) return res.status(400).json({message:"Organization membership slug is not recognized. Ask your organization administrator."});
  const user=await User.create({...data,email:data.email.toLowerCase(),passwordHash:await bcrypt.hash(data.password,12)});
  await log(user._id,"USER_REGISTERED",user.email);
  res.status(201).json({token:tokenFor(user),user:{id:user._id,name:user.name,email:user.email,role:user.role}});
}));
app.post("/api/auth/login",asyncRoute(async(req,res)=>{
  const {email,password}=req.body;
  const user=await User.findOne({email:String(email||"").toLowerCase()});
  if(!user||!(await bcrypt.compare(password||"",user.passwordHash))) return res.status(401).json({message:"Invalid email or password."});
  await log(user._id,"USER_LOGIN",user.email);
  res.json({token:tokenFor(user),user:{id:user._id,name:user.name,email:user.email,role:user.role}});
}));
app.get("/api/auth/me",auth,asyncRoute(async(req,res)=>{
  const u=await User.findById(req.user.id).select("-passwordHash");
  if(!u) return res.status(404).json({message:"User not found"});
  res.json({user:{id:u._id,name:u.name,email:u.email,role:u.role,organizationSlug:u.organizationSlug}});
}));
app.get("/api/organizations",asyncRoute(async(req,res)=>res.json(await Organization.find({active:true}).select("name slug"))));

app.get("/api/elections",auth,asyncRoute(async(req,res)=>{
  const rows=await Election.find().sort({startAt:-1});
  const voted=await Vote.find({voter:req.user.id}).select("election");
  const ids=new Set(voted.map(v=>String(v.election)));
  res.json(rows.map(e=>({...e.toObject(),hasVoted:ids.has(String(e._id))})));
}));
app.get("/api/elections/:id",auth,asyncRoute(async(req,res)=>{
  const e=await Election.findById(req.params.id);
  if(!e) return res.status(404).json({message:"Election not found"});
  const candidates=await Candidate.find({election:e._id});
  const hasVoted=!!await Vote.exists({election:e._id,voter:req.user.id});
  res.json({election:e,candidates,hasVoted});
}));
app.post("/api/elections",auth,allow("election_admin","system_admin"),asyncRoute(async(req,res)=>{
  const d=z.object({title:z.string().min(3),organization:z.string().min(2),description:z.string().optional(),startAt:z.string(),endAt:z.string(),positions:z.array(z.string()).default([]),status:z.enum(["draft","scheduled","active"]).default("draft")}).parse(req.body);
  if(new Date(d.endAt)<=new Date(d.startAt)) return res.status(400).json({message:"End date must be after start date."});
  const e=await Election.create({...d,createdBy:req.user.id});
  await log(req.user.id,"ELECTION_CREATED",e._id,e.title); res.status(201).json(e);
}));
app.patch("/api/elections/:id",auth,allow("election_admin","system_admin"),asyncRoute(async(req,res)=>{
  const e=await Election.findByIdAndUpdate(req.params.id,{$set:req.body},{new:true,runValidators:true});
  if(!e) return res.status(404).json({message:"Election not found"});
  await log(req.user.id,"ELECTION_UPDATED",e._id,e.title); res.json(e);
}));
app.post("/api/elections/:id/candidates",auth,allow("election_admin","system_admin"),asyncRoute(async(req,res)=>{
  const e=await Election.findById(req.params.id); if(!e) return res.status(404).json({message:"Election not found"});
  const d=z.object({name:z.string().min(2),position:z.string().min(2),symbol:z.string().min(1),department:z.string().optional(),className:z.string().optional(),photoUrl:z.string().url().optional().or(z.literal("")),biography:z.string().optional(),manifesto:z.string().optional()}).parse(req.body);
  const c=await Candidate.create({...d,election:e._id}); await log(req.user.id,"CANDIDATE_ADDED",c._id,c.name); res.status(201).json(c);
}));
app.post("/api/votes/:electionId",auth,allow("voter"),asyncRoute(async(req,res)=>{
  const e=await Election.findById(req.params.electionId);
  if(!e) return res.status(404).json({message:"Election not found"});
  const now=new Date();
  if(e.status!=="active"||now<e.startAt||now>e.endAt) return res.status(400).json({message:"This election is not currently open."});
  const selections=z.array(z.object({position:z.string(),candidate:z.string()})).min(1).parse(req.body.selections);
  const candidateIds=selections.map(s=>s.candidate);
  const valid=await Candidate.find({_id:{$in:candidateIds},election:e._id});
  if(valid.length!==candidateIds.length) return res.status(400).json({message:"One or more candidate selections are invalid."});
  const allowedPositions=new Set(e.positions.length?e.positions:valid.map(c=>c.position));
  if(selections.some(s=>!allowedPositions.has(s.position))) return res.status(400).json({message:"Invalid position selected."});
  if(new Set(selections.map(s=>s.position)).size!==selections.length) return res.status(400).json({message:"Choose only one candidate per position."});
  const receipt=randomBytes(12).toString("hex").toUpperCase();
  const receiptHash=await bcrypt.hash(receipt,10);
  // Unique compound index is the final server-side guard against double voting.
  try {
    await Vote.create({election:e._id,voter:req.user.id,selections:selections.map(s=>({position:s.position,candidate:s.candidate})),receiptHash});
  } catch(err) {
    if(err.code===11000) return res.status(409).json({message:"A vote has already been submitted for this election."});
    throw err;
  }
  await log(req.user.id,"VOTE_SUBMITTED",e._id,"Ballot stored; selections are not included in activity logs.");
  res.status(201).json({message:"Your vote has been recorded.",receipt});
}));
app.get("/api/elections/:id/results",auth,asyncRoute(async(req,res)=>{
  const e=await Election.findById(req.params.id); if(!e) return res.status(404).json({message:"Election not found"});
  if(!e.resultsPublished && !["election_admin","system_admin"].includes(req.user.role)) return res.status(403).json({message:"Results have not been published."});
  const totals=await Vote.aggregate([{$match:{election:e._id}},{$unwind:"$selections"},{$group:{_id:{candidate:"$selections.candidate",position:"$selections.position"},votes:{$sum:1}}}]);
  const candidates=await Candidate.find({election:e._id});
  const results=candidates.map(c=>({candidateId:c._id,name:c.name,position:c.position,symbol:c.symbol,votes:totals.find(t=>String(t._id.candidate)===String(c._id))?.votes||0}));
  res.json({election:e,totalVotes:await Vote.countDocuments({election:e._id}),results});
}));
app.patch("/api/elections/:id/publish-results",auth,allow("election_admin","system_admin"),asyncRoute(async(req,res)=>{
  const e=await Election.findByIdAndUpdate(req.params.id,{resultsPublished:true,status:"completed"},{new:true});
  if(!e) return res.status(404).json({message:"Election not found"});
  await log(req.user.id,"RESULTS_PUBLISHED",e._id,e.title); res.json(e);
}));
app.get("/api/admin/overview",auth,allow("election_admin","system_admin"),asyncRoute(async(req,res)=>{
  const [users,elections,active,orgs,votes,candidates]=await Promise.all([
    User.countDocuments(),Election.countDocuments(),Election.countDocuments({status:"active"}),Organization.countDocuments(),Vote.countDocuments(),Candidate.countDocuments()
  ]);
  res.json({users,elections,active,organizations:orgs,votes,candidates});
}));
app.get("/api/admin/users",auth,allow("system_admin"),asyncRoute(async(req,res)=>res.json(await User.find().select("-passwordHash").sort({createdAt:-1}).limit(300))));
app.patch("/api/admin/users/:id/role",auth,allow("system_admin"),asyncRoute(async(req,res)=>{
  const role=z.enum(["voter","election_admin","system_admin"]).parse(req.body.role);
  const u=await User.findByIdAndUpdate(req.params.id,{role},{new:true}).select("-passwordHash");
  if(!u) return res.status(404).json({message:"User not found"});
  await log(req.user.id,"USER_ROLE_CHANGED",u._id,role); res.json(u);
}));
app.get("/api/admin/activity",auth,allow("system_admin","election_admin"),asyncRoute(async(req,res)=>res.json(await Activity.find().sort({createdAt:-1}).limit(100).populate("actor","name email"))));
app.post("/api/admin/organizations",auth,allow("system_admin"),asyncRoute(async(req,res)=>{
  const d=z.object({name:z.string().min(2),slug:z.string().min(2).regex(/^[a-z0-9-]+$/)}).parse(req.body);
  const o=await Organization.create(d); res.status(201).json(o);
}));

app.use((err,req,res,next)=>{
  if(err instanceof z.ZodError) return res.status(400).json({message:"Please check the submitted fields.",errors:err.issues});
  console.error(err); res.status(500).json({message:"Something went wrong. Please try again."});
});
const port=process.env.PORT||4000;
await mongoose.connect(process.env.MONGO_URI||"mongodb://127.0.0.1:27017/votex");
app.listen(port,()=>console.log(`VOTEX API running on http://localhost:${port}`));
